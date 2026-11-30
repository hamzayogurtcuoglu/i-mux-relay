package main

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSecret(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer
	if err := run(context.Background(), []string{"secret", "--data", dir, "--domain", "relay.example.com"}, &out, &out); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "secret"))
	if err != nil {
		t.Fatal(err)
	}
	sec := strings.TrimSpace(string(b))
	if len(sec) != 43 {
		t.Fatalf("secret %q", sec)
	}
	want := "https://relay.example.com#" + sec
	if !strings.Contains(out.String(), want) {
		t.Errorf("output %q lacks %q", out.String(), want)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(filepath.Join(dir, "secret")); fi.Mode().Perm() != 0o600 {
			t.Errorf("mode %v", fi.Mode())
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "domain")); err == nil {
		t.Error("secret recorded the domain: only the server does")
	}
	// The server recorded its domain; secret then needs no flags.
	if err := os.WriteFile(filepath.Join(dir, "domain"), []byte("relay.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	_ = run(context.Background(), []string{"secret", "--data", dir}, &out, &out)
	if !strings.Contains(out.String(), want) {
		t.Errorf("without flags, the link %q is not printed again: %q", want, out.String())
	}
	// --new leaves the rooms' keys: each computer keeps its room.
	rooms := filepath.Join(dir, "rooms")
	keys := `{"AAAAAAAAAAAAAAAAAAAAAA": "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU"}` + "\n"
	if err := os.WriteFile(rooms, []byte(keys), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	_ = run(context.Background(), []string{"secret", "--new", "--data", dir}, &out, &out)
	if strings.Contains(out.String(), sec) {
		t.Error("--new kept the secret")
	}
	if b, err := os.ReadFile(rooms); err != nil || string(b) != keys {
		t.Errorf("--new changed the rooms' keys: %q %v", b, err)
	}
}

func TestSslip(t *testing.T) {
	if n := sslipName(net.ParseIP("203.0.113.7")); n != "203-0-113-7.sslip.io" {
		t.Error(n)
	}
	for ip, want := range map[string]bool{"203.0.113.7": true, "8.8.8.8": true, "10.0.0.1": false, "192.168.1.2": false, "100.100.1.1": false, "127.0.0.1": false, "169.254.1.1": false} {
		if got := isPublic(net.ParseIP(ip).To4()); got != want {
			t.Errorf("%s: %v", ip, got)
		}
	}
}

func TestUnknownCommand(t *testing.T) {
	var out bytes.Buffer
	if err := run(context.Background(), []string{"nope"}, &out, &out); err == nil {
		t.Error("unknown command accepted")
	}
}

func TestServeNoTLS(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // starts and stops at once
	var out bytes.Buffer
	if err := run(ctx, []string{"--no-tls", "--listen", "127.0.0.1:0", "--data", t.TempDir()}, &out, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "https://<your domain>") {
		t.Errorf("output %q", out.String())
	}
}

// TestServeBadRoomKeys: a rooms' keys file that cannot be read stops the
// relay, naming the file.
func TestServeBadRoomKeys(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "rooms")
	if err := os.WriteFile(p, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out bytes.Buffer
	if err := run(ctx, []string{"--no-tls", "--listen", "127.0.0.1:0", "--data", dir}, &out, &out); err == nil || !strings.Contains(err.Error(), p) {
		t.Errorf("serving with %s unreadable: %v", p, err)
	}
}
