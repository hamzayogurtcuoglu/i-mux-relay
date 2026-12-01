package relay

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	secret = "s3cr3t-s3cr3t-s3cr3t-s3cr3t-s3cr3t-s3cr3t-x"
	room1  = "AAAAAAAAAAAAAAAAAAAAAA"
	room2  = "BBBBBBBBBBBBBBBBBBBBBB"
)

// Room keys: 32 bytes in URL-safe base64 without padding.
var (
	key1 = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	key2 = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))
)

// keySum is the SHA-256 of room key rk, as the relay keeps it.
func keySum(rk string) string {
	b, _ := base64.RawURLEncoding.DecodeString(rk)
	s := sha256.Sum256(b)
	return base64.RawURLEncoding.EncodeToString(s[:])
}

// oneListener hands out one connection, then waits until closed.
type oneListener struct {
	c    net.Conn
	once sync.Once
	done chan struct{}
}

func (l *oneListener) Accept() (net.Conn, error) {
	var c net.Conn
	l.once.Do(func() { c = l.c })
	if c != nil {
		return c, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

func (l *oneListener) Close() error {
	select {
	case <-l.done:
	default:
		close(l.done)
	}
	return nil
}
func (l *oneListener) Addr() net.Addr { return l.c.LocalAddr() }

// wsClientConn is the computer's side of the WebSocket, as a net.Conn.
type wsClientConn struct {
	net.Conn
	ws *wsConn
}

func (c *wsClientConn) Read(b []byte) (int, error)  { return c.ws.Read(b) }
func (c *wsClientConn) Write(b []byte) (int, error) { return c.ws.Write(b) }
func (c *wsClientConn) Close() error                { return c.ws.Close() }

// connectRequest is the computer's WebSocket handshake (RELAY-PROTOCOL v1),
// with the room key rk ("": none, as an older i-mux).
func connectRequest(conn net.Conn, room, sec, key, rk string) {
	if rk != "" {
		rk = "X-Imux-Room-Key: " + rk + "\r\n"
	}
	fmt.Fprintf(conn, "GET /v1/connect?room=%s HTTP/1.1\r\nHost: relay\r\nAuthorization: Bearer %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Protocol: %s\r\n%s\r\n", room, sec, key, Subprotocol, rk)
}

// computer connects a fake i-mux computer serving h to room, with no room
// key (an older i-mux); stop closes it.
func computer(t *testing.T, base, room, sec string, h http.Handler) (status int, stop func()) {
	t.Helper()
	return keyedComputer(t, base, room, sec, "", h)
}

// keyedComputer is computer with the room key rk.
func keyedComputer(t *testing.T, base, room, sec, rk string, h http.Handler) (status int, stop func()) {
	t.Helper()
	var conn net.Conn
	var err error
	if host, ok := strings.CutPrefix(base, "https://"); ok {
		// As i-mux does: HTTP/1.1 only, so the relay can take the connection.
		conn, err = tls.Dial("tcp", host, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	} else {
		conn, err = net.Dial("tcp", strings.TrimPrefix(base, "http://"))
	}
	if err != nil {
		t.Fatal(err)
	}
	key := wsKey()
	connectRequest(conn, room, sec, key, rk)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = conn.Close()
		return resp.StatusCode, func() {}
	}
	if resp.Header.Get("Sec-WebSocket-Accept") != wsAccept(key) || resp.Header.Get("Sec-WebSocket-Protocol") != Subprotocol {
		t.Fatalf("handshake answer %v", resp.Header)
	}
	var p http.Protocols
	p.SetUnencryptedHTTP2(true)
	srv := &http.Server{Handler: h, Protocols: &p}
	ln := &oneListener{c: &wsClientConn{conn, newWS(br, conn, conn, true)}, done: make(chan struct{})}
	go func() { _ = srv.Serve(ln) }()
	return resp.StatusCode, func() { _ = srv.Close(); _ = conn.Close() }
}

func newRelay(t *testing.T, cfg Config) (*Relay, string) {
	t.Helper()
	if cfg.Secret == "" {
		cfg.Secret = secret
	}
	rl, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(rl)
	t.Cleanup(ts.Close)
	return rl, ts.URL
}

// logs is what a relay logged, read while it writes.
type logs struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *logs) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

// wait waits until the log holds s, and returns the log.
func (l *logs) wait(t *testing.T, s string) string {
	t.Helper()
	out := ""
	for i := 0; i < 200; i++ {
		l.mu.Lock()
		out = l.b.String()
		l.mu.Unlock()
		if strings.Contains(out, s) {
			return out
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("the log lacks %q:\n%s", s, out)
	return ""
}

func waitRooms(t *testing.T, rl *Relay, n int) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if rl.Rooms() == n {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("rooms = %d, want %d", rl.Rooms(), n)
}

func get(t *testing.T, u string, hdr ...string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", u, nil)
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp, string(b)
}

func TestForward(t *testing.T) {
	rl, base := newRelay(t, Config{})
	var seen *http.Request
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		fmt.Fprintf(w, "path=%s query=%s", r.URL.Path, r.URL.RawQuery)
	})
	code, stop := computer(t, base, room1, secret, h)
	defer stop()
	if code != 101 {
		t.Fatalf("connect: %d", code)
	}
	waitRooms(t, rl, 1)
	resp, body := get(t, base+"/r/"+room1+"/api/events?d=x&a=y", "Cookie", "c=1", "Authorization", "Bearer z", "Accept", "text/event-stream", "Last-Event-ID", "7")
	if resp.StatusCode != 200 || body != "path=/api/events query=d=x&a=y" {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	if resp.Header.Get("Content-Security-Policy") != "default-src 'self'" {
		t.Errorf("response headers not passed on: %v", resp.Header)
	}
	if seen.Header.Get("Cookie") != "" || seen.Header.Get("Authorization") != "" {
		t.Errorf("dropped headers reached the computer: %v", seen.Header)
	}
	if seen.Header.Get("Accept") != "text/event-stream" || seen.Header.Get("Last-Event-ID") != "7" || seen.Header.Get("X-Imux-Relay") != "v1" {
		t.Errorf("headers: %v", seen.Header)
	}
	resp, _ = get(t, base+"/r/"+room1)
	if resp.StatusCode != 308 || resp.Header.Get("Location") != "/r/"+room1+"/" {
		t.Errorf("no slash: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, body = get(t, base+"/r/"+room1+"/")
	if resp.StatusCode != 200 || !strings.HasPrefix(body, "path=/ ") {
		t.Errorf("root: %d %q", resp.StatusCode, body)
	}
}

func TestStream(t *testing.T) {
	_, base := newRelay(t, Config{})
	release := make(chan struct{})
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: one\n\n")
		w.(http.Flusher).Flush()
		<-release
		fmt.Fprint(w, "data: two\n\n")
	})
	_, stop := computer(t, base, room1, secret, h)
	defer stop()
	time.Sleep(50 * time.Millisecond)
	resp, err := http.Get(base + "/r/" + room1 + "/api/events")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	line, err := br.ReadString('\n')
	if err != nil || line != "data: one\n" {
		t.Fatalf("first event did not arrive before the second: %q %v", line, err)
	}
	close(release)
	rest, _ := io.ReadAll(br)
	if !strings.Contains(string(rest), "data: two") {
		t.Errorf("rest %q", rest)
	}
}

func TestAway(t *testing.T) {
	rl, base := newRelay(t, Config{})
	resp, body := get(t, base+"/r/"+room1+"/")
	if resp.StatusCode != 503 || !strings.Contains(body, "not connected") {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	resp, _ = get(t, base+"/r/short/")
	if resp.StatusCode != 404 {
		t.Errorf("malformed room: %d", resp.StatusCode)
	}
	_, stop := computer(t, base, room1, secret, http.NotFoundHandler())
	waitRooms(t, rl, 1)
	stop()
	waitRooms(t, rl, 0)
	resp, _ = get(t, base+"/r/"+room1+"/")
	if resp.StatusCode != 503 {
		t.Errorf("after leaving: %d", resp.StatusCode)
	}
}

func TestConnectRefused(t *testing.T) {
	_, base := newRelay(t, Config{MaxRooms: 1})
	if code, _ := computer(t, base, room1, "wrong", http.NotFoundHandler()); code != 401 {
		t.Errorf("wrong secret: %d", code)
	}
	if code, _ := computer(t, base, "bad", secret, http.NotFoundHandler()); code != 400 {
		t.Errorf("bad room: %d", code)
	}
	req, _ := http.NewRequest("GET", base+"/v1/connect?room="+room1, nil)
	req.Header.Set("Authorization", "Bearer "+secret)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 426 || resp.Header.Get("Sec-WebSocket-Protocol") != Subprotocol {
		t.Errorf("no upgrade: %d %v", resp.StatusCode, resp.Header)
	}
	_, stop := computer(t, base, room1, secret, http.NotFoundHandler())
	defer stop()
	if code, _ := computer(t, base, room2, secret, http.NotFoundHandler()); code != 429 {
		t.Errorf("full: %d", code)
	}
}

func TestReplace(t *testing.T) {
	rl, base := newRelay(t, Config{})
	say := func(s string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, s) })
	}
	_, stop1 := computer(t, base, room1, secret, say("old"))
	defer stop1()
	waitRooms(t, rl, 1)
	_, stop2 := computer(t, base, room1, secret, say("new"))
	defer stop2()
	for i := 0; i < 100; i++ {
		if _, body := get(t, base+"/r/"+room1+"/"); body == "new" {
			waitRooms(t, rl, 1)
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the newer connection never took the room")
}

// TestRoomKey: a key claims a free room and takes it again, replacing the
// live connection (which the log says); another key, or none, is refused
// with 409, leaves the room's computer be, and is logged without a key.
func TestRoomKey(t *testing.T) {
	var lg logs
	_, base := newRelay(t, Config{Log: log.New(&lg, "", 0)})
	say := func(s string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, s) })
	}
	code, stop1 := keyedComputer(t, base, room1, secret, key1, say("first"))
	defer stop1()
	if code != 101 {
		t.Fatalf("a key on a free room: %d", code)
	}
	code, stop2 := keyedComputer(t, base, room1, secret, key1, say("second"))
	defer stop2()
	if code != 101 {
		t.Fatalf("the same key again: %d", code)
	}
	lg.wait(t, "(replaced its previous connection)")
	if code, _ := keyedComputer(t, base, room1, secret, key2, say("other")); code != 409 {
		t.Errorf("another key: %d", code)
	}
	if code, _ := computer(t, base, room1, secret, say("none")); code != 409 {
		t.Errorf("no key: %d", code)
	}
	if _, body := get(t, base+"/r/"+room1+"/"); body != "second" {
		t.Errorf("after the refusals, phones reach %q", body)
	}
	out := lg.wait(t, "room AAAA… refused from ")
	if strings.Count(out, ": it has another key") != 2 {
		t.Errorf("refusals logged: %s", out)
	}
	for _, s := range []string{room1, key1, key2, keySum(key1), keySum(key2)} {
		if strings.Contains(out, s) {
			t.Errorf("the log shows %q: %s", s, out)
		}
	}
}

// TestRoomKeyNone: with no key (an older i-mux) a computer takes a room
// that has none, as before, and claims nothing: a key then claims it.
func TestRoomKeyNone(t *testing.T) {
	_, base := newRelay(t, Config{})
	for i, rk := range []string{"", "", key1} {
		code, stop := keyedComputer(t, base, room1, secret, rk, http.NotFoundHandler())
		defer stop()
		if code != 101 {
			t.Fatalf("connection %d: %d", i+1, code)
		}
	}
	if code, _ := keyedComputer(t, base, room1, secret, key2, http.NotFoundHandler()); code != 409 {
		t.Errorf("another key once claimed: %d", code)
	}
}

// TestRoomKeyMalformed: a room key that is not 32 bytes in URL-safe base64
// without padding is refused with 400.
func TestRoomKeyMalformed(t *testing.T) {
	_, base := newRelay(t, Config{})
	for _, rk := range []string{
		key1[:42], // short
		key1 + "A",
		base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)), // padded
		key1[:42] + "=",
		"+" + key1[1:],                // not URL-safe
		strings.Repeat("A", 42) + "B", // bits beyond the 32 bytes
	} {
		if code, _ := keyedComputer(t, base, room1, secret, rk, http.NotFoundHandler()); code != 400 {
			t.Errorf("%q: %d", rk, code)
		}
	}
}

// TestRoomKeysKept: a claim is written to the file (0600, the key's
// SHA-256 and not the key), which a new relay, as after a restart, reads
// and keeps when it writes the next claim.
func TestRoomKeysKept(t *testing.T) {
	p := filepath.Join(t.TempDir(), "rooms")
	kept := func() map[string]string {
		var m map[string]string
		b, err := os.ReadFile(p)
		if err == nil {
			err = json.Unmarshal(b, &m)
		}
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	h := http.NotFoundHandler()
	_, base := newRelay(t, Config{RoomKeys: p})
	code, stop := keyedComputer(t, base, room1, secret, key1, h)
	stop()
	if code != 101 {
		t.Fatalf("a claim: %d", code)
	}
	if m := kept(); len(m) != 1 || m[room1] != keySum(key1) {
		t.Errorf("the file keeps %v", m)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
			t.Errorf("mode %v", fi.Mode())
		}
	}
	_, base = newRelay(t, Config{RoomKeys: p})
	if code, _ := keyedComputer(t, base, room1, secret, key2, h); code != 409 {
		t.Errorf("another key after a restart: %d", code)
	}
	code, stop = keyedComputer(t, base, room1, secret, key1, h)
	stop()
	if code != 101 {
		t.Errorf("the key after a restart: %d", code)
	}
	code, stop = keyedComputer(t, base, room2, secret, key2, h)
	stop()
	if m := kept(); code != 101 || len(m) != 2 || m[room1] != keySum(key1) || m[room2] != keySum(key2) {
		t.Errorf("a second claim: %d, the file keeps %v", code, m)
	}
}

// TestRoomKeysFile: a claim that cannot be written is refused with 500 and
// not kept; a file that cannot be read stops the relay, naming the file.
func TestRoomKeysFile(t *testing.T) {
	_, base := newRelay(t, Config{RoomKeys: filepath.Join(t.TempDir(), "gone", "rooms")})
	if code, _ := keyedComputer(t, base, room1, secret, key1, http.NotFoundHandler()); code != 500 {
		t.Errorf("a claim not written: %d", code)
	}
	code, stop := computer(t, base, room1, secret, http.NotFoundHandler())
	defer stop()
	if code != 101 {
		t.Errorf("no key after a claim not written: %d", code)
	}
	p := filepath.Join(t.TempDir(), "rooms")
	for _, bad := range []string{"{", "[]", `{"` + room1 + `": "` + key1[:20] + `"}`, `{"short": "` + keySum(key1) + `"}`} {
		if err := os.WriteFile(p, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := New(Config{Secret: secret, RoomKeys: p}); err == nil || !strings.Contains(err.Error(), p) {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

// TestRoomKeysLimit: beyond MaxKeys a new claim is refused with 429; a room
// claimed before, and a room taken without a key, are not.
func TestRoomKeysLimit(t *testing.T) {
	_, base := newRelay(t, Config{MaxKeys: 1})
	h := http.NotFoundHandler()
	code, stop := keyedComputer(t, base, room1, secret, key1, h)
	defer stop()
	if code != 101 {
		t.Fatalf("a claim: %d", code)
	}
	if code, _ := keyedComputer(t, base, room2, secret, key2, h); code != 429 {
		t.Errorf("a claim beyond the limit: %d", code)
	}
	code, stop = keyedComputer(t, base, room1, secret, key1, h)
	defer stop()
	if code != 101 {
		t.Errorf("a room claimed before: %d", code)
	}
	code, stop = computer(t, base, room2, secret, h)
	defer stop()
	if code != 101 {
		t.Errorf("no key: %d", code)
	}
}

// TestRoomKeyRace: computers that claim a free room at once, each with its
// own key: exactly one takes it.
func TestRoomKeyRace(t *testing.T) {
	_, base := newRelay(t, Config{RoomKeys: filepath.Join(t.TempDir(), "rooms")})
	const n = 8
	start := make(chan struct{})
	codes := make(chan int, n)
	for i := range n {
		conn, err := net.Dial("tcp", strings.TrimPrefix(base, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		rk := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{byte(i)}, 32))
		go func() {
			<-start
			connectRequest(conn, room1, secret, wsKey(), rk)
			code := 0
			if resp, err := http.ReadResponse(bufio.NewReader(conn), nil); err == nil {
				code = resp.StatusCode
			}
			codes <- code
		}()
	}
	close(start)
	won := 0
	for range n {
		switch code := <-codes; code {
		case 101:
			won++
		case 409:
		default:
			t.Errorf("a claim answered %d", code)
		}
	}
	if won != 1 {
		t.Errorf("%d computers took the room, want 1", won)
	}
}

func TestLimits(t *testing.T) {
	_, base := newRelay(t, Config{Rate: 1, Burst: 4})
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("computer read: %v", err)
		}
	})
	_, stop := computer(t, base, room1, secret, h)
	defer stop()
	time.Sleep(50 * time.Millisecond)
	resp, err := http.Post(base+"/r/"+room1+"/api/cmd", "application/json", strings.NewReader(strings.Repeat("x", MaxBody+1)))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 413 {
		t.Errorf("big body: %d", resp.StatusCode)
	}
	req, _ := http.NewRequest("PUT", base+"/r/"+room1+"/x", nil)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 405 {
		t.Errorf("PUT: %d", resp.StatusCode)
	}
	// The connection, the POST and the PUT used three of four tokens; the
	// next passes, then 429.
	if r, _ := get(t, base+"/healthz"); r.StatusCode != 200 {
		t.Errorf("third: %d", r.StatusCode)
	}
	if r, _ := get(t, base+"/healthz"); r.StatusCode != 429 {
		t.Errorf("fourth: %d", r.StatusCode)
	}
}

// TestUploadLimit: a photo, POST api/upload, may be up to MaxUpload, where
// any other body stops at MaxBody (D135 in i-mux).
func TestUploadLimit(t *testing.T) {
	rl, base := newRelay(t, Config{})
	got := make(chan int64, 1)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, err := io.Copy(io.Discard, r.Body)
		if err != nil {
			t.Errorf("computer read: %v", err)
		}
		got <- n
		w.WriteHeader(http.StatusNoContent)
	})
	code, stop := computer(t, base, room1, secret, h)
	defer stop()
	if code != 101 {
		t.Fatalf("connect: %d", code)
	}
	waitRooms(t, rl, 1)
	post := func(path string, body io.Reader, hdr ...string) int {
		t.Helper()
		req, _ := http.NewRequest("POST", base+"/r/"+room1+path, body)
		req.Header.Set("Content-Type", "application/json")
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	photo := strings.Repeat("x", 2<<20)
	// With its length, as a browser sends it, and of a length not known.
	for _, body := range []io.Reader{strings.NewReader(photo), io.MultiReader(strings.NewReader(photo))} {
		if c := post("/api/upload", body); c != 204 {
			t.Fatalf("a 2 MiB photo: %d", c)
		}
		if n := <-got; n != 2<<20 {
			t.Errorf("the computer got %d bytes of a 2 MiB photo", n)
		}
	}
	// The relay answers before the body is sent.
	if c := post("/api/upload", strings.NewReader(strings.Repeat("x", MaxUpload+1)), "Expect", "100-continue"); c != 413 {
		t.Errorf("over MaxUpload: %d", c)
	}
	if c := post("/api/upload/x", strings.NewReader(strings.Repeat("x", MaxBody+1))); c != 413 {
		t.Errorf("a big body elsewhere: %d", c)
	}
}

func TestCheckAndPages(t *testing.T) {
	_, base := newRelay(t, Config{TLS: true})
	if r, _ := get(t, base+"/v1/check", "Authorization", "Bearer "+secret); r.StatusCode != 204 {
		t.Errorf("check: %d", r.StatusCode)
	}
	if r, _ := get(t, base+"/v1/check", "Authorization", "Bearer nope"); r.StatusCode != 401 {
		t.Errorf("check wrong: %d", r.StatusCode)
	}
	r, body := get(t, base+"/")
	if r.StatusCode != 200 || !strings.Contains(body, "i-mux relay") || r.Header.Get("Strict-Transport-Security") == "" {
		t.Errorf("home: %d %q %v", r.StatusCode, body, r.Header)
	}
	if r, _ := get(t, base+"/elsewhere"); r.StatusCode != 404 {
		t.Errorf("elsewhere: %d", r.StatusCode)
	}
}

func TestPingDropsDeadComputer(t *testing.T) {
	rl, base := newRelay(t, Config{PingAfter: 50 * time.Millisecond, PingTimeout: 50 * time.Millisecond})
	// A computer that upgrades and then never speaks HTTP/2.
	conn, err := net.Dial("tcp", strings.TrimPrefix(base, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	connectRequest(conn, room1, secret, wsKey(), "")
	waitRooms(t, rl, 1)
	// The first request makes the relay open HTTP/2; nothing answers.
	go func() {
		c := &http.Client{Timeout: 2 * time.Second}
		if r, err := c.Get(base + "/r/" + room1 + "/"); err == nil {
			_ = r.Body.Close()
		}
	}()
	waitRooms(t, rl, 0)
}

func TestLimiter(t *testing.T) {
	l := newLimiter(2, 2)
	t0 := time.Unix(1000, 0)
	for i, want := range []bool{true, true, false} {
		if got := l.allow("a", t0); got != want {
			t.Fatalf("request %d: %v", i+1, got)
		}
	}
	if !l.allow("b", t0) {
		t.Error("addresses share a bucket")
	}
	if !l.allow("a", t0.Add(500*time.Millisecond)) {
		t.Error("no refill")
	}
}

func TestOverTLS(t *testing.T) {
	rl, err := New(Config{Secret: secret, TLS: true})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(rl)
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()
	code, stop := computer(t, ts.URL, room1, secret, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "hello over tls")
	}))
	defer stop()
	if code != 101 {
		t.Fatalf("connect: %d", code)
	}
	waitRooms(t, rl, 1)
	resp, err := ts.Client().Get(ts.URL + "/r/" + room1 + "/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.ProtoMajor != 2 || string(b) != "hello over tls" || resp.Header.Get("Strict-Transport-Security") == "" {
		t.Errorf("%s %q %v", resp.Proto, b, resp.Header)
	}
}
