package relay

// A WebSocket (RFC 6455) that carries a byte stream in its binary
// messages, as i-mux's docs/RELAY-PROTOCOL.md v1 has the computer's
// connection. i-mux keeps the same file in internal/phone; the two follow
// the protocol, not each other.

import (
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"sync"
)

// Subprotocol names the protocol's version inside the WebSocket.
const Subprotocol = "imux-relay.v1"

// wsMaxFrame is the largest payload a data frame may carry.
const wsMaxFrame = 1 << 20

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// wsAccept is the Sec-WebSocket-Accept for a Sec-WebSocket-Key.
func wsAccept(key string) string {
	h := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(h[:])
}

// wsKey makes a Sec-WebSocket-Key.
func wsKey() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return base64.StdEncoding.EncodeToString(b[:])
}

const (
	opCont   = 0x0
	opText   = 0x1
	opBinary = 0x2
	opClose  = 0x8
	opPing   = 0x9
	opPong   = 0xA
)

var errWSProtocol = errors.New("websocket: protocol error")

// wsConn reads and writes the byte stream of a WebSocket. client is the
// side that masks its frames (the computer).
type wsConn struct {
	r      io.Reader
	w      io.Writer
	c      io.Closer
	client bool

	// The data frame being read.
	remain  int64
	masked  bool
	maskKey [4]byte
	maskPos int

	wmu       sync.Mutex
	closeOnce sync.Once
}

func newWS(r io.Reader, w io.Writer, c io.Closer, client bool) *wsConn {
	return &wsConn{r: r, w: w, c: c, client: client}
}

func (ws *wsConn) Read(b []byte) (int, error) {
	for ws.remain == 0 {
		if err := ws.nextFrame(); err != nil {
			return 0, err
		}
	}
	if int64(len(b)) > ws.remain {
		b = b[:ws.remain]
	}
	n, err := ws.r.Read(b)
	if ws.masked {
		for i := range b[:n] {
			b[i] ^= ws.maskKey[ws.maskPos&3]
			ws.maskPos++
		}
	}
	ws.remain -= int64(n)
	if err == io.EOF && ws.remain > 0 {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

// nextFrame reads frame headers until a data frame with a payload begins,
// answering control frames on the way.
func (ws *wsConn) nextFrame() error {
	var h [2]byte
	if _, err := io.ReadFull(ws.r, h[:]); err != nil {
		return err
	}
	op := h[0] & 0x0F
	if h[0]&0x70 != 0 { // no extension was agreed
		return errWSProtocol
	}
	masked := h[1]&0x80 != 0
	if masked == ws.client { // the server's frames are not masked, the client's are
		return errWSProtocol
	}
	n := int64(h[1] & 0x7F)
	switch n {
	case 126:
		var e [2]byte
		if _, err := io.ReadFull(ws.r, e[:]); err != nil {
			return err
		}
		n = int64(binary.BigEndian.Uint16(e[:]))
	case 127:
		var e [8]byte
		if _, err := io.ReadFull(ws.r, e[:]); err != nil {
			return err
		}
		n = int64(binary.BigEndian.Uint64(e[:]))
	}
	var key [4]byte
	if masked {
		if _, err := io.ReadFull(ws.r, key[:]); err != nil {
			return err
		}
	}
	switch op {
	case opBinary, opCont:
		if n > wsMaxFrame || n < 0 {
			return errWSProtocol
		}
		ws.remain, ws.masked, ws.maskKey, ws.maskPos = n, masked, key, 0
		return nil
	case opPing, opPong, opClose:
		if n > 125 || h[0]&0x80 == 0 {
			return errWSProtocol
		}
		p := make([]byte, n)
		if _, err := io.ReadFull(ws.r, p); err != nil {
			return err
		}
		if masked {
			for i := range p {
				p[i] ^= key[i&3]
			}
		}
		switch op {
		case opPing:
			return ws.writeFrame(opPong, p)
		case opClose:
			ws.sendClose()
			return io.EOF
		}
		return nil
	}
	return errWSProtocol // text, or an opcode with no meaning here
}

func (ws *wsConn) Write(b []byte) (int, error) {
	n := 0
	for len(b) > 0 {
		chunk := b[:min(len(b), 32<<10)]
		if err := ws.writeFrame(opBinary, chunk); err != nil {
			return n, err
		}
		n += len(chunk)
		b = b[len(chunk):]
	}
	return n, nil
}

// writeFrame writes one final frame, masked when this is the client.
func (ws *wsConn) writeFrame(op byte, p []byte) error {
	hdr := make([]byte, 0, 14+len(p))
	hdr = append(hdr, 0x80|op)
	var m byte
	if ws.client {
		m = 0x80
	}
	switch {
	case len(p) < 126:
		hdr = append(hdr, m|byte(len(p)))
	case len(p) <= 0xFFFF:
		hdr = append(hdr, m|126)
		hdr = binary.BigEndian.AppendUint16(hdr, uint16(len(p)))
	default:
		hdr = append(hdr, m|127)
		hdr = binary.BigEndian.AppendUint64(hdr, uint64(len(p)))
	}
	if ws.client {
		var key [4]byte
		_, _ = rand.Read(key[:])
		hdr = append(hdr, key[:]...)
		start := len(hdr)
		hdr = append(hdr, p...)
		for i := range hdr[start:] {
			hdr[start+i] ^= key[i&3]
		}
	} else {
		hdr = append(hdr, p...)
	}
	ws.wmu.Lock()
	defer ws.wmu.Unlock()
	_, err := ws.w.Write(hdr)
	return err
}

func (ws *wsConn) sendClose() {
	ws.closeOnce.Do(func() { _ = ws.writeFrame(opClose, []byte{0x03, 0xE8}) }) // 1000, normal
}

// Close says goodbye and closes the connection.
func (ws *wsConn) Close() error {
	ws.sendClose()
	return ws.c.Close()
}
