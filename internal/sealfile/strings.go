package sealfile

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"strings"
)

// A generated string is what a board shows for a person to pass on by another
// route: the string that opens a red card, or the phrase of a recovery file.
//
// It is 15 random bytes, which is exactly 24 symbols of Crockford base32, plus
// one check symbol: 25 symbols in five groups of five. 120 bits, uniform by
// construction. The check symbol lets a board say "mistyped" before it tries
// to open anything. It is not a security control.

const (
	// StringBytes is the number of random bytes in a generated string.
	StringBytes = 15

	stringSymbols = 25
	crockford     = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	checkLabel    = "yip.string.check.v1"
)

var (
	// ErrStringFormat reports text that cannot be a generated string: wrong
	// length, or a symbol outside the alphabet.
	ErrStringFormat = errors.New("sealfile: not a generated string")
	// ErrStringMistyped reports a well-formed string whose check symbol is wrong.
	ErrStringMistyped = errors.New("sealfile: string was mistyped (check symbol does not match)")
)

// NewString draws a fresh string.
func NewString() (text string, raw [StringBytes]byte, err error) {
	if _, err = io.ReadFull(rand.Reader, raw[:]); err != nil {
		return "", raw, err
	}
	return FormatString(raw), raw, nil
}

func checkSymbol(raw [StringBytes]byte) byte {
	h := sha256.New()
	h.Write([]byte(checkLabel))
	h.Write(raw[:])
	return crockford[h.Sum(nil)[0]>>3]
}

// FormatString renders raw as five dash-separated groups of five symbols.
func FormatString(raw [StringBytes]byte) string {
	var sym [stringSymbols]byte
	// 15 bytes are 24 groups of 5 bits, taken most significant bit first.
	var acc uint64
	bits := 0
	n := 0
	for _, b := range raw {
		acc = acc<<8 | uint64(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			sym[n] = crockford[(acc>>uint(bits))&31]
			n++
		}
	}
	sym[n] = checkSymbol(raw)
	var sb strings.Builder
	for i := 0; i < stringSymbols; i += 5 {
		if i > 0 {
			sb.WriteByte('-')
		}
		sb.Write(sym[i : i+5])
	}
	return sb.String()
}

// ParseString reads a string as a person may have typed it. Case is folded,
// spaces and dashes are dropped, I and L are read as 1 and O as 0. U is not in
// the alphabet and is refused.
func ParseString(text string) (raw [StringBytes]byte, err error) {
	var vals [stringSymbols]byte
	n := 0
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case c == ' ' || c == '-' || c == '\t' || c == '\n' || c == '\r':
			continue
		case c >= 'a' && c <= 'z':
			c -= 'a' - 'A'
		}
		switch c {
		case 'I', 'L':
			c = '1'
		case 'O':
			c = '0'
		}
		v := strings.IndexByte(crockford, c)
		if v < 0 || n == stringSymbols {
			return raw, ErrStringFormat
		}
		vals[n] = byte(v)
		n++
	}
	if n != stringSymbols {
		return raw, ErrStringFormat
	}
	var acc uint64
	bits := 0
	out := 0
	for _, v := range vals[:stringSymbols-1] {
		acc = acc<<5 | uint64(v)
		bits += 5
		for bits >= 8 {
			bits -= 8
			raw[out] = byte(acc >> uint(bits))
			out++
		}
	}
	if crockford[vals[stringSymbols-1]] != checkSymbol(raw) {
		return [StringBytes]byte{}, ErrStringMistyped
	}
	return raw, nil
}
