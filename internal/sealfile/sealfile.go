// Package sealfile holds what the vault, recovery key files and cards share:
// one framing, limits that are checked before anything is allocated, an
// authenticated seal, and the strings a board generates for a person to pass
// on by another route.
//
// Framing of every file:
//
//	magic(8) ‖ version(1) ‖ hlen(4, big-endian) ‖ header(hlen) ‖ sealed
//
// The header is clear text. Everything before sealed is the associated data
// of the seal, so no header field can change without the open failing. Until
// an open has succeeded a header is a claim and nothing more.
package sealfile

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	// MaxHeader bounds the clear header of every kind.
	MaxHeader = 4096
	// KeySize is the size of every symmetric key used here (AES-256).
	KeySize = 32
	// NonceSize is the AES-GCM nonce size.
	NonceSize = 12

	prefixLen = 8 + 1 + 4
	tagSize   = 16
)

var (
	// ErrFormat reports a file that is not a well-formed file of the expected kind.
	ErrFormat = errors.New("sealfile: not a well-formed file of this kind")
	// ErrTooLarge reports a file or header over its kind's limit.
	ErrTooLarge = errors.New("sealfile: file exceeds its size limit")
	// ErrOpen reports a seal that did not open: a wrong key or changed bytes.
	// The two cannot be told apart.
	ErrOpen = errors.New("sealfile: seal did not open (wrong key or changed file)")
)

// Kind identifies one file format.
type Kind struct {
	Magic   [8]byte
	Version byte
	MaxFile int64
}

// Prefix returns magic ‖ version ‖ hlen ‖ header: the clear part of a file and
// the associated data of its seal.
func Prefix(k Kind, header []byte) ([]byte, error) {
	if len(header) == 0 || len(header) > MaxHeader {
		return nil, fmt.Errorf("%w: header of %d bytes", ErrTooLarge, len(header))
	}
	out := make([]byte, 0, prefixLen+len(header))
	out = append(out, k.Magic[:]...)
	out = append(out, k.Version)
	out = binary.BigEndian.AppendUint32(out, uint32(len(header)))
	out = append(out, header...)
	return out, nil
}

// Split checks raw against k and returns its header, its sealed part and the
// associated data (the clear prefix). The returned slices alias raw.
func Split(k Kind, raw []byte) (header, sealed, aad []byte, err error) {
	if int64(len(raw)) > k.MaxFile {
		return nil, nil, nil, ErrTooLarge
	}
	if len(raw) < prefixLen {
		return nil, nil, nil, fmt.Errorf("%w: too short", ErrFormat)
	}
	if [8]byte(raw[:8]) != k.Magic {
		return nil, nil, nil, fmt.Errorf("%w: wrong magic", ErrFormat)
	}
	if raw[8] != k.Version {
		return nil, nil, nil, fmt.Errorf("%w: unsupported version %d", ErrFormat, raw[8])
	}
	hlen := binary.BigEndian.Uint32(raw[9:13])
	if hlen == 0 || hlen > MaxHeader {
		return nil, nil, nil, fmt.Errorf("%w: header of %d bytes", ErrTooLarge, hlen)
	}
	if uint64(len(raw)-prefixLen) < uint64(hlen) {
		return nil, nil, nil, fmt.Errorf("%w: truncated header", ErrFormat)
	}
	end := prefixLen + int(hlen)
	return raw[prefixLen:end], raw[end:], raw[:end], nil
}

// ReadFile reads a whole file of kind k. The size is taken from the open
// descriptor and compared with the kind's limit before a byte is read.
//
// Only a regular file is read, and the open itself never waits. A named pipe
// put where a file is expected would otherwise hold the caller for as long as
// nobody writes to it. On Unix the file is opened without blocking and the
// open descriptor is then examined, so it does not matter what the name
// pointed to a moment earlier. Other systems get a weaker check, described at
// openForRead.
func ReadFile(k Kind, path string) ([]byte, error) {
	f, err := openForRead(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: not a regular file", ErrFormat)
	}
	if fi.Size() > k.MaxFile {
		return nil, ErrTooLarge
	}
	// The file may grow between Stat and Read; the reader is bounded as well.
	raw, err := io.ReadAll(io.LimitReader(f, k.MaxFile+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > k.MaxFile {
		return nil, ErrTooLarge
	}
	return raw, nil
}

// NewNonce returns a fresh random nonce.
func NewNonce() ([]byte, error) {
	n := make([]byte, NonceSize)
	if _, err := io.ReadFull(rand.Reader, n); err != nil {
		return nil, err
	}
	return n, nil
}

func aead(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("sealfile: key of %d bytes", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Seal encrypts plaintext with AES-256-GCM under key and nonce, bound to aad.
func Seal(key, nonce, aad, plaintext []byte) ([]byte, error) {
	g, err := aead(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) != NonceSize {
		return nil, fmt.Errorf("sealfile: nonce of %d bytes", len(nonce))
	}
	return g.Seal(nil, nonce, plaintext, aad), nil
}

// Open reverses Seal. Any failure is ErrOpen.
func Open(key, nonce, aad, sealed []byte) ([]byte, error) {
	g, err := aead(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) != NonceSize || len(sealed) < tagSize {
		return nil, ErrOpen
	}
	pt, err := g.Open(nil, nonce, sealed, aad)
	if err != nil {
		return nil, ErrOpen
	}
	return pt, nil
}

// DeriveKey is HKDF-SHA256 with an explicit salt and label.
func DeriveKey(secret, salt []byte, info string, n int) ([]byte, error) {
	if len(secret) == 0 || info == "" {
		return nil, errors.New("sealfile: empty secret or label")
	}
	return hkdf.Key(sha256.New, secret, salt, info, n)
}

// Wipe overwrites b with zeros. Best effort: Go gives no guarantee that the
// runtime holds no other copy.
func Wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
