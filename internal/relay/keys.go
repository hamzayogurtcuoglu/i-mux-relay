package relay

// Room keys (D132, i-mux's docs/RELAY-PROTOCOL.md): a room is its
// computer's. The relay keeps the SHA-256 of the first key a room was
// connected with, in a file so that restarts keep it, and from then on
// takes the room only with that key.

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
)

// roomKeyHeader carries the computer's room key on its connection.
const roomKeyHeader = "X-Imux-Room-Key"

var (
	errOtherKey = errors.New("the room has another key")
	errFull     = errors.New("the relay is full")
	errKeysFull = errors.New("the relay keeps no more rooms' keys")
)

// roomKeySum is the SHA-256 of the room key a computer sent: nil when it
// sent none (an older i-mux); ok is false when the key is not 32 bytes in
// URL-safe base64 without padding (43 characters).
func roomKeySum(h http.Header) (sum *[32]byte, ok bool) {
	v := h.Values(roomKeyHeader)
	if len(v) == 0 {
		return nil, true
	}
	if len(v) > 1 || len(v[0]) != 43 {
		return nil, false
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(v[0])
	if err != nil || len(b) != 32 {
		return nil, false
	}
	s := sha256.Sum256(b)
	return &s, true
}

// fits reports whether a computer with the room key whose SHA-256 is sum
// (nil: none) may take room name: any may while the room has no key, then
// only that key. The caller holds rl.mu.
func (rl *Relay) fits(name string, sum *[32]byte) bool {
	k, claimed := rl.keys[name]
	return !claimed || (sum != nil && subtle.ConstantTimeCompare(k[:], sum[:]) == 1)
}

// admit decides whether a computer with the room key whose SHA-256 is sum
// may take room name, and claims the room for that key when it has none
// yet: on disk first, so that a restart cannot forget a claim that was
// answered.
func (rl *Relay) admit(name string, sum *[32]byte) error {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if !rl.fits(name, sum) {
		return errOtherKey
	}
	if _, had := rl.rooms[name]; !had && len(rl.rooms) >= rl.cfg.MaxRooms {
		return errFull
	}
	if _, claimed := rl.keys[name]; claimed || sum == nil {
		return nil
	}
	if len(rl.keys) >= rl.cfg.MaxKeys {
		return errKeysFull
	}
	rl.keys[name] = *sum
	if err := saveKeys(rl.cfg.RoomKeys, rl.keys); err != nil {
		delete(rl.keys, name)
		return err
	}
	return nil
}

// loadKeys reads the rooms' keys kept in path ("": none are kept). A file
// that does not exist keeps none; one that cannot be read is an error
// naming it, as a relay that forgot the keys would give rooms away.
func loadKeys(path string) (map[string][32]byte, error) {
	keys := map[string][32]byte{}
	if path == "" {
		return keys, nil
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return keys, nil
	}
	if err != nil {
		return nil, fmt.Errorf("the rooms' keys: %w", err)
	}
	var m map[string]string
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("the rooms' keys in %s: %w", path, err)
	}
	for name, s := range m {
		sum, err := base64.RawURLEncoding.Strict().DecodeString(s)
		if !ValidRoom(name) || err != nil || len(sum) != sha256.Size {
			return nil, fmt.Errorf("the rooms' keys in %s: an entry is not a room and a SHA-256", path)
		}
		keys[name] = [32]byte(sum)
	}
	return keys, nil
}

// saveKeys writes the rooms' keys to path ("": nowhere) as a JSON object,
// room to SHA-256 in URL-safe base64: whole, into a file beside it (0600)
// then renamed over it.
func saveKeys(path string, keys map[string][32]byte) error {
	if path == "" {
		return nil
	}
	m := make(map[string]string, len(keys))
	for name, sum := range keys {
		m[name] = base64.RawURLEncoding.EncodeToString(sum[:])
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
		return err
	}
	// The rename on disk too, where a folder can be synced (not Windows).
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
