package main

import (
	"bytes"
	"context"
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
	want := "imux phone relay https://relay.example.com --secret " + sec
	if !strings.Contains(out.String(), want) {
		t.Errorf("output %q lacks %q", out.String(), want)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(filepath.Join(dir, "secret")); fi.Mode().Perm() != 0o600 {
			t.Errorf("mode %v", fi.Mode())
		}
	}
	out.Reset()
	_ = run(context.Background(), []string{"secret", "--data", dir}, &out, &out)
	if !strings.Contains(out.String(), sec) {
		t.Error("the secret changed without --new")
	}
	out.Reset()
	_ = run(context.Background(), []string{"secret", "--new", "--data", dir}, &out, &out)
	if strings.Contains(out.String(), sec) {
		t.Error("--new kept the secret")
	}
}

func TestServeNeedsDomain(t *testing.T) {
	var out bytes.Buffer
	err := run(context.Background(), []string{"--data", t.TempDir()}, &out, &out)
	if err == nil || !strings.Contains(err.Error(), "--domain") {
		t.Fatalf("err %v", err)
	}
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
