package relay

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"testing"
)

func wsPair() (client, server *wsConn, cc, sc net.Conn) {
	cc, sc = net.Pipe()
	return newWS(cc, cc, cc, true), newWS(sc, sc, sc, false), cc, sc
}

// TestWSStream: bytes written on either side arrive in order on the other,
// across frames of every length encoding.
func TestWSStream(t *testing.T) {
	client, server, _, _ := wsPair()
	for _, n := range []int{0, 1, 125, 126, 65535, 65536, 200_000} {
		data := make([]byte, n)
		_, _ = rand.Read(data)
		for _, dir := range []struct {
			w, r *wsConn
			name string
		}{{client, server, "client→server"}, {server, client, "server→client"}} {
			errc := make(chan error, 1)
			go func() { _, err := dir.w.Write(data); errc <- err }()
			got := make([]byte, n)
			if _, err := io.ReadFull(dir.r, got); err != nil {
				t.Fatalf("%s %d: %v", dir.name, n, err)
			}
			if err := <-errc; err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, data) {
				t.Fatalf("%s %d: bytes differ", dir.name, n)
			}
		}
	}
}

// TestWSControl: a ping is answered with a pong while reading; a close ends
// the stream; a text frame and an unmasked client frame are refused.
func TestWSControl(t *testing.T) {
	client, server, _, sc := wsPair()
	// server is passed, not shared: this ping may be written only after the
	// pipe closed, with nothing ordering it before server is reassigned.
	go func(server *wsConn) { _ = server.writeFrame(opPing, []byte("hi")) }(server)
	got := make(chan []byte, 1)
	go func() {
		// The server reads the pong the client sends, then the data.
		b := make([]byte, 3)
		_, _ = io.ReadFull(server, b)
		got <- b
	}()
	go func() { _, _ = client.Write([]byte("abc")) }()
	b := make([]byte, 1)
	readDone := make(chan error, 1)
	go func() { _, err := client.Read(b); readDone <- err }() // answers the ping
	if g := <-got; string(g) != "abc" {
		t.Errorf("data after a ping: %q", g)
	}
	_ = sc.Close()
	<-readDone

	client, server, cc, _ := wsPair()
	go func() { _ = server.writeFrame(opText, []byte("x")) }()
	if _, err := client.Read(b); !errors.Is(err, errWSProtocol) {
		t.Errorf("text frame: %v", err)
	}
	_ = cc.Close()

	client, server, _, sc = wsPair()
	unmasked := newWS(nil, client.w, nil, false) // a client that does not mask
	go func() { _ = unmasked.writeFrame(opBinary, []byte("x")) }()
	if _, err := server.Read(b); !errors.Is(err, errWSProtocol) {
		t.Errorf("unmasked client frame: %v", err)
	}
	_ = sc.Close()

	client, server, _, _ = wsPair()
	go func() { _ = client.Close() }()
	if _, err := server.Read(b); err != io.EOF {
		t.Errorf("close: %v", err)
	}
}

func TestWSAccept(t *testing.T) {
	// RFC 6455's own example.
	if a := wsAccept("dGhlIHNhbXBsZSBub25jZQ=="); a != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		t.Error(a)
	}
}
