// Command imux-relay lets i-mux's phone app reach a computer from anywhere:
// the computer dials the relay, and the relay forwards the phone's requests
// to it. See i-mux's docs/RELAY-PROTOCOL.md.
package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/acme/autocert"

	"github.com/hamzayogurtcuoglu/i-mux-relay/internal/relay"
)

// version is set by the release build.
var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "imux-relay:", err)
		}
		os.Exit(2)
	}
}

const usage = `imux-relay: a relay for i-mux's phone app, on your own server.

  imux-relay [--domain relay.example.com]   HTTPS from Let's Encrypt (ports 443 and 80);
                                            with no domain, this server's address as a-b-c-d.sslip.io
  imux-relay --domain relay.example.com --cert F --key F
                                            HTTPS with your own certificate
  imux-relay --listen :8080 --no-tls [--domain relay.example.com] [--behind-proxy]
                                            plain HTTP behind your own HTTPS proxy
  imux-relay secret [--new]                 print the relay's link for i-mux (--new: a new secret)
  imux-relay version

Flags:
`

type options struct {
	domain, email, cert, key        string
	listen, httpsAddr, httpAddr     string
	data                            string
	noTLS, behindProxy              bool
	maxRooms, maxKeys, roomRequests int
	rate, burst                     float64
	newSecret                       bool
}

func flags(name string, o *options, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, usage)
		fs.PrintDefaults()
	}
	fs.StringVar(&o.domain, "domain", "", "the relay's domain name")
	fs.StringVar(&o.email, "email", "", "an e-mail for Let's Encrypt's notices (optional)")
	fs.StringVar(&o.cert, "cert", "", "a certificate file (with --key) instead of Let's Encrypt")
	fs.StringVar(&o.key, "key", "", "the certificate's key file")
	fs.StringVar(&o.listen, "listen", ":8080", "the address with --no-tls")
	fs.StringVar(&o.httpsAddr, "https", ":443", "the HTTPS address")
	fs.StringVar(&o.httpAddr, "http", ":80", "the HTTP address for Let's Encrypt and redirects")
	fs.StringVar(&o.data, "data", defaultData(), "the folder for the secret, the rooms' keys and certificates")
	fs.BoolVar(&o.noTLS, "no-tls", false, "serve plain HTTP (behind your own HTTPS proxy)")
	fs.BoolVar(&o.behindProxy, "behind-proxy", false, "take clients' addresses from X-Forwarded-For")
	fs.IntVar(&o.maxRooms, "max-rooms", 100, "computers connected at once")
	fs.IntVar(&o.maxKeys, "max-keys", 1000, "rooms' keys kept (one per computer)")
	fs.IntVar(&o.roomRequests, "room-requests", 100, "requests at once per computer")
	fs.Float64Var(&o.rate, "rate", 20, "requests a second per client address")
	fs.Float64Var(&o.burst, "burst", 40, "the burst above that rate")
	if name == "secret" {
		fs.BoolVar(&o.newSecret, "new", false, "make a new secret (computers must be set up again)")
	}
	return fs
}

func defaultData() string {
	if d := os.Getenv("IMUX_RELAY_DATA"); d != "" {
		return d
	}
	if h, err := os.UserHomeDir(); err == nil {
		return filepath.Join(h, ".imux-relay")
	}
	return ".imux-relay"
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var o options
	cmd := "serve"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	switch cmd {
	case "version":
		fmt.Fprintln(stdout, "imux-relay", version)
		return nil
	case "secret", "serve":
	default:
		return fmt.Errorf("unknown command %q (see imux-relay --help)", cmd)
	}
	fs := flags(cmd, &o, stderr)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected %q (see imux-relay --help)", fs.Arg(0))
	}
	sec, err := loadSecret(o.data, o.newSecret)
	if err != nil {
		return err
	}
	if err := resolveDomain(&o, cmd == "serve"); err != nil {
		return err
	}
	if cmd == "secret" {
		printLine(stdout, o, sec)
		return nil
	}
	return serve(ctx, o, sec, stdout, stderr)
}

// loadSecret reads the relay's secret, making it the first time (or anew).
func loadSecret(dir string, renew bool) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	p := filepath.Join(dir, "secret")
	if !renew {
		if b, err := os.ReadFile(p); err == nil {
			if s := strings.TrimSpace(string(b)); len(s) >= 32 {
				return s, nil
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
	}
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	s := base64.RawURLEncoding.EncodeToString(b[:])
	if err := os.WriteFile(p, []byte(s+"\n"), 0o600); err != nil {
		return "", err
	}
	return s, nil
}

func publicURL(o options) string {
	if o.domain == "" {
		return "https://<your domain>"
	}
	if !o.noTLS && o.httpsAddr != ":443" {
		if _, port, ok := strings.Cut(o.httpsAddr, ":"); ok && port != "" {
			return "https://" + o.domain + ":" + port
		}
	}
	return "https://" + o.domain
}

// Link is how the relay is handed to i-mux: its address with the secret in
// the fragment, which nothing sends anywhere.
func Link(o options, sec string) string { return publicURL(o) + "#" + sec }

func printLine(w io.Writer, o options, sec string) {
	l := Link(o, sec)
	fmt.Fprintf(w, "\nYour relay's link: paste it in i-mux, Phone → Connect a relay…\n\n  %s\n\n(or on the computer: imux phone relay '%s')\n\n", l, l)
}

// resolveDomain fills in the domain when none is given: the one the relay
// used before (kept in the data folder), else, when serving HTTPS, the
// server's public IPv4 address as a sslip.io name.
func resolveDomain(o *options, serving bool) error {
	p := filepath.Join(o.data, "domain")
	if o.domain == "" {
		if b, err := os.ReadFile(p); err == nil {
			o.domain = strings.TrimSpace(string(b))
		}
	}
	if o.domain == "" && serving && !o.noTLS {
		ip := publicIPv4()
		if ip == nil {
			return errors.New("no public IPv4 address here: give the relay's domain, as in imux-relay --domain relay.example.com")
		}
		o.domain = sslipName(ip)
	}
	if o.domain == "" || !serving {
		return nil // only the server records it: the file stays its user's
	}
	return os.WriteFile(p, []byte(o.domain+"\n"), 0o600)
}

// sslipName is a name that resolves to ip by itself (sslip.io).
func sslipName(ip net.IP) string {
	return strings.ReplaceAll(ip.To4().String(), ".", "-") + ".sslip.io"
}

var cgnat = &net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}

// publicIPv4 is the first public IPv4 address of this machine's interfaces,
// or nil (a server behind NAT, where a domain must be given).
func publicIPv4() net.IP {
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		if ip := ipn.IP.To4(); ip != nil && isPublic(ip) {
			return ip
		}
	}
	return nil
}

func isPublic(ip net.IP) bool {
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !cgnat.Contains(ip)
}

func serve(ctx context.Context, o options, sec string, stdout, stderr io.Writer) error {
	if (o.cert == "") != (o.key == "") {
		return errors.New("--cert and --key go together")
	}
	logger := log.New(stderr, "", log.LstdFlags)
	rl, err := relay.New(relay.Config{
		Secret: sec, RoomKeys: filepath.Join(o.data, "rooms"), MaxRooms: o.maxRooms, MaxKeys: o.maxKeys,
		RoomRequests: o.roomRequests, Rate: o.rate, Burst: o.burst, TLS: !o.noTLS, BehindProxy: o.behindProxy, Log: logger,
	})
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           rl,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	var plain *http.Server
	listen := func() error { return srv.ListenAndServe() }
	switch {
	case o.noTLS:
		srv.Addr = o.listen
		fmt.Fprintf(stdout, "i-mux relay on http://%s (behind your HTTPS proxy: %s)\n", o.listen, publicURL(o))
	case o.cert != "":
		srv.Addr = o.httpsAddr
		listen = func() error { return srv.ListenAndServeTLS(o.cert, o.key) }
		fmt.Fprintf(stdout, "i-mux relay on %s\n", publicURL(o))
	default:
		m := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(o.domain),
			Cache:      autocert.DirCache(filepath.Join(o.data, "certs")),
			Email:      o.email,
		}
		srv.Addr = o.httpsAddr
		srv.TLSConfig = m.TLSConfig()
		srv.TLSConfig.MinVersion = tls.VersionTLS12
		listen = func() error { return srv.ListenAndServeTLS("", "") }
		plain = &http.Server{Addr: o.httpAddr, Handler: m.HTTPHandler(nil), ReadHeaderTimeout: 10 * time.Second}
		fmt.Fprintf(stdout, "i-mux relay on %s (certificate from Let's Encrypt)\n", publicURL(o))
	}
	printLine(stdout, o, sec)
	errc := make(chan error, 2)
	go func() { errc <- listen() }()
	if plain != nil {
		go func() { errc <- plain.ListenAndServe() }()
	}
	select {
	case err := <-errc:
		_ = srv.Close()
		if plain != nil {
			_ = plain.Close()
		}
		return err
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if plain != nil {
		_ = plain.Shutdown(sctx)
	}
	// Computers' connections were taken over (hijacked): Shutdown leaves
	// them; Close after it ends whatever is left.
	_ = srv.Shutdown(sctx)
	_ = srv.Close()
	return nil
}
