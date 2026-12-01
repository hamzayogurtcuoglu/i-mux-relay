// Package relay forwards a phone's HTTP requests to the i-mux computer of a
// room, over the connection that computer dialed to the relay. It follows
// i-mux's docs/RELAY-PROTOCOL.md, version 1, and opens no message: what it
// passes is already sealed between the phone and the computer.
package relay

import (
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"regexp"
	"strings"
	"sync"
	"time"
)

// MaxBody is the largest request body a phone may send, but for a photo.
const MaxBody = 64 << 10

// MaxUpload is the largest photo a phone may send (POST api/upload): what
// i-mux reads for it, twice its 8 MiB photo and 1 MiB (D135 in i-mux).
const MaxUpload = 17 << 20

var roomRE = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)

// ValidRoom reports whether s is a well-formed room.
func ValidRoom(s string) bool { return roomRE.MatchString(s) }

// passed are the request headers a phone's request keeps.
var passed = []string{"Accept", "Accept-Language", "Content-Type", "Content-Length", "Last-Event-ID", "User-Agent"}

// Config is the relay's settings; zero values take the protocol's defaults.
type Config struct {
	// Secret is what a computer must present to connect.
	Secret string
	// MaxRooms is how many computers may be connected at once (100).
	MaxRooms int
	// RoomKeys is the file that keeps the rooms' keys (their SHA-256), so
	// that a room stays its computer's across restarts; "" keeps them in
	// memory only.
	RoomKeys string
	// MaxKeys is how many rooms' keys the relay keeps (1000).
	MaxKeys int
	// RoomRequests is how many requests a room serves at once (100).
	RoomRequests int
	// Rate and Burst limit each client address's requests per second (20, 40).
	Rate, Burst float64
	// TLS adds Strict-Transport-Security to the answers (the relay serves
	// HTTPS itself).
	TLS bool
	// BehindProxy takes the client's address from X-Forwarded-For's last
	// entry (the user's own proxy in front of the relay).
	BehindProxy bool
	// PingAfter and PingTimeout are the computer connection's liveness
	// check (30 s, 15 s); tests shorten them.
	PingAfter, PingTimeout time.Duration
	// Log receives one line per computer that connects or leaves; nil for
	// none. Nothing about the phones' requests is logged.
	Log *log.Logger
}

// Relay is the relay's HTTP handler.
type Relay struct {
	cfg   Config
	mu    sync.Mutex
	rooms map[string]*room
	keys  map[string][32]byte // the SHA-256 of each claimed room's key
	lim   *limiter
}

// New makes a relay, with the rooms' keys kept in cfg.RoomKeys; a file
// that cannot be read is an error.
func New(cfg Config) (*Relay, error) {
	if cfg.MaxRooms <= 0 {
		cfg.MaxRooms = 100
	}
	if cfg.MaxKeys <= 0 {
		cfg.MaxKeys = 1000
	}
	if cfg.RoomRequests <= 0 {
		cfg.RoomRequests = 100
	}
	if cfg.Rate <= 0 {
		cfg.Rate = 20
	}
	if cfg.Burst <= 0 {
		cfg.Burst = 40
	}
	if cfg.PingAfter <= 0 {
		cfg.PingAfter = 30 * time.Second
	}
	if cfg.PingTimeout <= 0 {
		cfg.PingTimeout = 15 * time.Second
	}
	keys, err := loadKeys(cfg.RoomKeys)
	if err != nil {
		return nil, err
	}
	return &Relay{cfg: cfg, rooms: map[string]*room{}, keys: keys, lim: newLimiter(cfg.Rate, cfg.Burst)}, nil
}

// Rooms is how many computers are connected.
func (rl *Relay) Rooms() int {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	return len(rl.rooms)
}

func (rl *Relay) logf(format string, args ...any) {
	if rl.cfg.Log != nil {
		rl.cfg.Log.Printf(format, args...)
	}
}

// ServeHTTP routes the protocol's paths.
func (rl *Relay) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if rl.cfg.TLS {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
	}
	if !rl.lim.allow(rl.clientAddr(r), time.Now()) {
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	p := r.URL.Path
	switch {
	case p == "/":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "This is an i-mux relay.\n")
	case p == "/healthz":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "ok\n")
	case p == "/v1/check":
		if !rl.authorized(r) {
			http.Error(w, "wrong secret", http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case p == "/v1/connect":
		rl.connect(w, r)
	case strings.HasPrefix(p, "/r/"):
		rl.forward(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (rl *Relay) clientAddr(r *http.Request) string {
	if rl.cfg.BehindProxy {
		if xff := r.Header.Values("X-Forwarded-For"); len(xff) > 0 {
			parts := strings.Split(xff[len(xff)-1], ",")
			if a := strings.TrimSpace(parts[len(parts)-1]); a != "" {
				return a
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (rl *Relay) authorized(r *http.Request) bool {
	got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return ok && rl.cfg.Secret != "" && subtle.ConstantTimeCompare([]byte(got), []byte(rl.cfg.Secret)) == 1
}

// hasToken reports whether a comma-separated header holds tok (any case).
func hasToken(h http.Header, name, tok string) bool {
	for _, v := range h.Values(name) {
		for _, t := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), tok) {
				return true
			}
		}
	}
	return false
}

// connect takes a computer's connection for a room (the protocol's "The
// computer's connection").
func (rl *Relay) connect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	name := r.URL.Query().Get("room")
	if !ValidRoom(name) {
		http.Error(w, "bad room", http.StatusBadRequest)
		return
	}
	if !rl.authorized(r) {
		http.Error(w, "wrong secret", http.StatusUnauthorized)
		return
	}
	sum, ok := roomKeySum(r.Header)
	if !ok {
		http.Error(w, "bad room key", http.StatusBadRequest)
		return
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	if !hasToken(r.Header, "Connection", "upgrade") || !hasToken(r.Header, "Upgrade", "websocket") ||
		r.Header.Get("Sec-WebSocket-Version") != "13" || key == "" || !hasToken(r.Header, "Sec-WebSocket-Protocol", Subprotocol) {
		w.Header().Set("Upgrade", "websocket")
		w.Header().Set("Sec-WebSocket-Version", "13")
		w.Header().Set("Sec-WebSocket-Protocol", Subprotocol)
		http.Error(w, "upgrade required", http.StatusUpgradeRequired)
		return
	}
	if r.ProtoMajor != 1 {
		http.Error(w, "connect with HTTP/1.1", http.StatusHTTPVersionNotSupported)
		return
	}
	addr := rl.clientAddr(r)
	switch err := rl.admit(name, sum); {
	case errors.Is(err, errFull):
		http.Error(w, "the relay is full", http.StatusTooManyRequests)
		return
	case errors.Is(err, errOtherKey):
		rl.logf("room %s… refused from %s: it has another key", name[:4], addr)
		http.Error(w, "the room belongs to another computer", http.StatusConflict)
		return
	case errors.Is(err, errKeysFull):
		rl.logf("room %s… refused from %s: %v", name[:4], addr, err)
		http.Error(w, "the relay is full", http.StatusTooManyRequests)
		return
	case err != nil:
		rl.logf("room %s… refused from %s: cannot keep its key: %v", name[:4], addr, err)
		http.Error(w, "cannot keep the room's key", http.StatusInternalServerError)
		return
	}
	conn, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		http.Error(w, "cannot take the connection", http.StatusInternalServerError)
		return
	}
	_ = conn.SetDeadline(time.Time{})
	if _, err := brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: " +
		wsAccept(key) + "\r\nSec-WebSocket-Protocol: " + Subprotocol + "\r\n\r\n"); err != nil {
		_ = conn.Close()
		return
	}
	if err := brw.Flush(); err != nil {
		_ = conn.Close()
		return
	}
	rm, err := rl.newRoom(name, &tunnel{Conn: conn, ws: newWS(brw.Reader, conn, conn, false)})
	if err != nil {
		_ = conn.Close()
		return
	}
	rl.mu.Lock()
	if !rl.fits(name, sum) {
		// The room was claimed after this computer, which has no key, was
		// admitted.
		rl.mu.Unlock()
		rm.close()
		rl.logf("room %s… refused from %s: it has another key", name[:4], addr)
		return
	}
	old := rl.rooms[name]
	rl.rooms[name] = rm
	rl.mu.Unlock()
	replaced := ""
	if old != nil {
		old.close()
		replaced = " (replaced its previous connection)"
	}
	rl.logf("room %s… connected from %s%s", name[:4], addr, replaced)
	go func() {
		<-rm.done
		rl.mu.Lock()
		if rl.rooms[name] == rm {
			delete(rl.rooms, name)
		}
		rl.mu.Unlock()
		rl.logf("room %s… left", name[:4])
	}()
}

// forward passes a phone's request to its room's computer (the protocol's
// "Forwarding").
func (rl *Relay) forward(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/r/")
	name, sub, slash := strings.Cut(rest, "/")
	if !ValidRoom(name) {
		http.NotFound(w, r)
		return
	}
	if !slash {
		u := "/r/" + name + "/"
		if r.URL.RawQuery != "" {
			u += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, u, http.StatusPermanentRedirect)
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodPost:
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	limit := int64(MaxBody)
	if r.Method == http.MethodPost && sub == "api/upload" {
		limit = MaxUpload
	}
	if r.ContentLength > limit {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return
	}
	rl.mu.Lock()
	rm := rl.rooms[name]
	rl.mu.Unlock()
	if rm == nil {
		away(w)
		return
	}
	select {
	case rm.slots <- struct{}{}:
		defer func() { <-rm.slots }()
	default:
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	rm.proxy(sub).ServeHTTP(w, r)
}

// away answers for a room whose computer is not connected.
func away(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = io.WriteString(w, `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>i-mux</title><p style="font:16px system-ui;margin:2em">This computer is not connected to the relay.</p>`)
}

// room is one computer's connection and the HTTP/2 client over it.
type room struct {
	name  string
	conn  *tunnel
	cc    *http.ClientConn
	slots chan struct{}
	done  chan struct{}
	once  sync.Once
}

// newRoom opens HTTP/2 over the computer's connection at once, so that a
// computer that leaves is noticed before any phone asks for it.
func (rl *Relay) newRoom(name string, conn *tunnel) (*room, error) {
	rm := &room{name: name, conn: conn, slots: make(chan struct{}, rl.cfg.RoomRequests), done: make(chan struct{})}
	conn.onClose = rm.close
	var dialed sync.Once
	var p http.Protocols
	p.SetUnencryptedHTTP2(true)
	tr := &http.Transport{
		Protocols: &p,
		HTTP2: &http.HTTP2Config{
			SendPingTimeout: rl.cfg.PingAfter,
			PingTimeout:     rl.cfg.PingTimeout,
		},
		// The computer's connection is the only one there is: it is handed
		// out once.
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			var c net.Conn
			dialed.Do(func() { c = conn })
			if c == nil {
				return nil, errGone
			}
			return c, nil
		},
		DisableCompression: true,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cc, err := tr.NewClientConn(ctx, "http", "computer:80")
	if err != nil {
		return nil, err
	}
	rm.cc = cc
	// cc.Close, within rm.close, may run the hook itself: close the room
	// from another goroutine, as the tunnel does.
	cc.SetStateHook(func(cc *http.ClientConn) {
		if cc.Err() != nil {
			go rm.close()
		}
	})
	return rm, nil
}

var errGone = errors.New("relay: the computer is not connected")

func (rm *room) close() {
	rm.once.Do(func() {
		close(rm.done)
		_ = rm.conn.Close()
		if rm.cc != nil {
			_ = rm.cc.Close()
		}
	})
}

func (rm *room) proxy(sub string) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			out := pr.Out
			out.URL.Scheme = "http"
			out.URL.Host = "computer"
			out.URL.Path = "/" + sub
			out.URL.RawPath = ""
			out.Host = "computer"
			h := http.Header{}
			for _, k := range passed {
				if v := pr.In.Header.Values(k); len(v) > 0 {
					h[k] = v
				}
			}
			h.Set("X-Imux-Relay", "v1")
			out.Header = h
		},
		Transport:     rm.cc,
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
				return
			}
			if r.Context().Err() != nil {
				return // the phone left
			}
			away(w)
		},
	}
}

// tunnel is the hijacked connection's byte stream, carried by its
// WebSocket (reading first what the HTTP server had already buffered), and
// closing its room on any end.
type tunnel struct {
	net.Conn // the connection under the WebSocket: addresses, deadlines
	ws       *wsConn
	onClose  func()
	once     sync.Once
}

func (t *tunnel) Read(b []byte) (int, error) {
	n, err := t.ws.Read(b)
	if err != nil {
		t.ended()
	}
	return n, err
}

func (t *tunnel) Write(b []byte) (int, error) {
	n, err := t.ws.Write(b)
	if err != nil {
		t.ended()
	}
	return n, err
}

func (t *tunnel) Close() error {
	// The close frame is a courtesy: never wait long on a computer that
	// does not read.
	_ = t.SetWriteDeadline(time.Now().Add(time.Second))
	err := t.ws.Close()
	t.ended()
	return err
}

func (t *tunnel) ended() {
	t.once.Do(func() {
		if t.onClose != nil {
			go t.onClose()
		}
	})
}
