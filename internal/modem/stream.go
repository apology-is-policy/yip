package modem

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
)

const MaxBytes = 256 << 20
const chunk = 64 << 10

// A zero length ends one direction. Its authenticated trailer declares the
// complete byte count and digest. A transport EOF between frames is truncation.
func Send(dst io.Writer, src io.Reader) ([32]byte, error) {
	var digest [32]byte
	h := sha256.New()
	buf := make([]byte, chunk+4)
	var count uint64
	for {
		n, err := src.Read(buf[4:])
		if n > 0 {
			count += uint64(n)
			if count > MaxBytes {
				return digest, errors.New("Modem transfer exceeds 256 MiB")
			}
			h.Write(buf[4 : 4+n])
			binary.BigEndian.PutUint32(buf[:4], uint32(n))
			if _, werr := dst.Write(buf[:4+n]); werr != nil {
				return digest, werr
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return digest, err
		}
	}
	copy(digest[:], h.Sum(nil))
	var end [44]byte
	binary.BigEndian.PutUint64(end[4:12], count)
	copy(end[12:], digest[:])
	_, err := dst.Write(end[:])
	return digest, err
}
func Receive(dst io.Writer, src io.Reader) ([32]byte, error) {
	var digest [32]byte
	h := sha256.New()
	buf := make([]byte, chunk)
	var count uint64
	for {
		if _, err := io.ReadFull(src, buf[:4]); err != nil {
			return digest, errors.New("Modem stream ended before its completion record")
		}
		n := binary.BigEndian.Uint32(buf[:4])
		if n == 0 {
			break
		}
		count += uint64(n)
		if n > chunk || count > MaxBytes {
			return digest, errors.New("Modem frame exceeds the transfer limit")
		}
		if _, err := io.ReadFull(src, buf[:n]); err != nil {
			return digest, err
		}
		h.Write(buf[:n])
		if wrote, err := dst.Write(buf[:n]); err != nil {
			return digest, err
		} else if wrote != int(n) {
			return digest, io.ErrShortWrite
		}
	}
	var trailer [40]byte
	if _, err := io.ReadFull(src, trailer[:]); err != nil {
		return digest, err
	}
	copy(digest[:], h.Sum(nil))
	if binary.BigEndian.Uint64(trailer[:8]) != count || subtle.ConstantTimeCompare(digest[:], trailer[8:]) != 1 {
		return digest, errors.New("Modem completion digest or byte count differs")
	}
	return digest, nil
}
