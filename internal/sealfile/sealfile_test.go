package sealfile

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var testKind = Kind{Magic: [8]byte{'Y', 'I', 'P', 'T', 'E', 'S', 'T', 0}, Version: 1, MaxFile: 1024}

// The expected strings were computed by a separate implementation (integer
// arithmetic in Python), not by this package.
var stringVectors = []struct{ rawHex, text string }{
	{"000000000000000000000000000000", "00000-00000-00000-00000-0000X"},
	{"ffffffffffffffffffffffffffffff", "ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ-ZZZZB"},
	{"0102030405060708090a0b0c0d0e0f", "04106-1050R-3GG28-A1C60-T3GFJ"},
	{"c4a5f6e19b07d2385a6cf01e3d4b7a", "RJJZD-RCV0Z-93GPK-CY0F3-TJVTD"},
}

func TestStringVectors(t *testing.T) {
	for _, v := range stringVectors {
		b, err := hex.DecodeString(v.rawHex)
		if err != nil {
			t.Fatal(err)
		}
		raw := [StringBytes]byte(b)
		if got := FormatString(raw); got != v.text {
			t.Errorf("FormatString(%s) = %q, want %q", v.rawHex, got, v.text)
		}
		got, err := ParseString(v.text)
		if err != nil || got != raw {
			t.Errorf("ParseString(%q) = %x, %v; want %s", v.text, got, err, v.rawHex)
		}
	}
}

func TestStringTypingTolerance(t *testing.T) {
	const canon = "04106-1050R-3GG28-A1C60-T3GFJ"
	want, err := ParseString(canon)
	if err != nil {
		t.Fatal(err)
	}
	for _, typed := range []string{
		"041061050r3gg28a1c60t3gfj",       // lower case, no dashes
		" 04106 1050R 3GG28 A1C60 T3GFJ ", // spaces
		"O4IO6-lO5OR-3GG28-AIC6O-T3GFJ",   // O for 0, I and l for 1
		"04106-1050R-3GG28-A1C60-T3GFJ\n", // trailing newline
		"0-4-1-0-6-1-0-5-0-R-3-G-G-2-8-A-1-C-6-0-T-3-G-F-J",
	} {
		got, err := ParseString(typed)
		if err != nil || got != want {
			t.Errorf("ParseString(%q) = %x, %v", typed, got, err)
		}
	}
}

func TestStringRefusals(t *testing.T) {
	for name, tc := range map[string]struct {
		text string
		want error
	}{
		"empty":            {"", ErrStringFormat},
		"short":            {"04106-1050R-3GG28-A1C60-T3GF", ErrStringFormat},
		"long":             {"04106-1050R-3GG28-A1C60-T3GFJ0", ErrStringFormat},
		"letter U":         {"U4106-1050R-3GG28-A1C60-T3GFJ", ErrStringFormat},
		"punctuation":      {"04106-1050R-3GG28-A1C60-T3GF!", ErrStringFormat},
		"non-ASCII":        {"04106-1050R-3GG28-A1C60-T3GFé", ErrStringFormat},
		"wrong check":      {"04106-1050R-3GG28-A1C60-T3GFK", ErrStringMistyped},
		"one symbol wrong": {"04107-1050R-3GG28-A1C60-T3GFJ", ErrStringMistyped},
	} {
		got, err := ParseString(tc.text)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: ParseString(%q) error = %v, want %v", name, tc.text, err, tc.want)
		}
		if got != ([StringBytes]byte{}) {
			t.Errorf("%s: returned bytes with an error", name)
		}
	}
}

func TestNewStringRoundTrip(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 64; i++ {
		text, raw, err := NewString()
		if err != nil {
			t.Fatal(err)
		}
		if len(text) != 29 || strings.Count(text, "-") != 4 {
			t.Fatalf("unexpected shape %q", text)
		}
		back, err := ParseString(text)
		if err != nil || back != raw {
			t.Fatalf("round trip of %q failed: %v", text, err)
		}
		if seen[text] {
			t.Fatalf("string %q drawn twice", text)
		}
		seen[text] = true
	}
}

func TestFramingRoundTripAndRefusals(t *testing.T) {
	header := []byte("header-bytes")
	prefix, err := Prefix(testKind, header)
	if err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{7}, KeySize)
	nonce, err := NewNonce()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := Seal(key, nonce, prefix, []byte("secret body"))
	if err != nil {
		t.Fatal(err)
	}
	file := append(bytes.Clone(prefix), sealed...)

	h, s, aad, err := Split(testKind, file)
	if err != nil || !bytes.Equal(h, header) || !bytes.Equal(aad, prefix) {
		t.Fatalf("Split: %q %v", h, err)
	}
	pt, err := Open(key, nonce, aad, s)
	if err != nil || string(pt) != "secret body" {
		t.Fatalf("Open: %q %v", pt, err)
	}

	// Every single-byte change anywhere in the file must stop the open or the split.
	for i := range file {
		mut := bytes.Clone(file)
		mut[i] ^= 0x01
		h2, s2, aad2, err := Split(testKind, mut)
		if err != nil {
			continue
		}
		_ = h2
		if _, err := Open(key, nonce, aad2, s2); !errors.Is(err, ErrOpen) {
			t.Fatalf("byte %d changed and the file still opened (err=%v)", i, err)
		}
	}
	// Truncation at every length.
	for n := 0; n < len(file); n++ {
		h2, s2, aad2, err := Split(testKind, file[:n])
		if err != nil {
			continue
		}
		_ = h2
		if _, err := Open(key, nonce, aad2, s2); !errors.Is(err, ErrOpen) {
			t.Fatalf("file truncated to %d bytes still opened", n)
		}
	}
	// A wrong key and a wrong nonce.
	if _, err := Open(bytes.Repeat([]byte{8}, KeySize), nonce, aad, s); !errors.Is(err, ErrOpen) {
		t.Fatalf("wrong key: %v", err)
	}
	other, _ := NewNonce()
	if _, err := Open(key, other, aad, s); !errors.Is(err, ErrOpen) {
		t.Fatalf("wrong nonce: %v", err)
	}
}

func TestSplitLimitsAndKinds(t *testing.T) {
	prefix, _ := Prefix(testKind, []byte("h"))
	file := append(prefix, make([]byte, 32)...)

	otherMagic := testKind
	otherMagic.Magic[0] = 'Z'
	if _, _, _, err := Split(otherMagic, file); !errors.Is(err, ErrFormat) {
		t.Errorf("another kind's magic accepted: %v", err)
	}
	otherVersion := testKind
	otherVersion.Version = 2
	if _, _, _, err := Split(otherVersion, file); !errors.Is(err, ErrFormat) {
		t.Errorf("another version accepted: %v", err)
	}
	if _, _, _, err := Split(testKind, make([]byte, testKind.MaxFile+1)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("oversize file: %v", err)
	}
	// A header length that claims more than the limit, and more than the file holds.
	huge := bytes.Clone(file)
	huge[9], huge[10], huge[11], huge[12] = 0xff, 0xff, 0xff, 0xff
	if _, _, _, err := Split(testKind, huge); !errors.Is(err, ErrTooLarge) {
		t.Errorf("header length 2^32-1: %v", err)
	}
	over := bytes.Clone(file)
	over[9], over[10], over[11], over[12] = 0, 0, 0x0f, 0xff // 4095 > what the file holds
	if _, _, _, err := Split(testKind, over); !errors.Is(err, ErrFormat) {
		t.Errorf("header longer than the file: %v", err)
	}
	zero := bytes.Clone(file)
	zero[9], zero[10], zero[11], zero[12] = 0, 0, 0, 0
	if _, _, _, err := Split(testKind, zero); !errors.Is(err, ErrTooLarge) {
		t.Errorf("empty header: %v", err)
	}
	if _, err := Prefix(testKind, make([]byte, MaxHeader+1)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("oversize header on write: %v", err)
	}
}

func TestReadFileBounds(t *testing.T) {
	dir := t.TempDir()
	ok := filepath.Join(dir, "ok")
	if err := os.WriteFile(ok, make([]byte, testKind.MaxFile), 0o600); err != nil {
		t.Fatal(err)
	}
	if raw, err := ReadFile(testKind, ok); err != nil || int64(len(raw)) != testKind.MaxFile {
		t.Fatalf("file at the limit: %d, %v", len(raw), err)
	}
	big := filepath.Join(dir, "big")
	if err := os.WriteFile(big, make([]byte, testKind.MaxFile+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(testKind, big); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("file one byte over the limit: %v", err)
	}
	if _, err := ReadFile(testKind, dir); !errors.Is(err, ErrFormat) {
		t.Fatalf("a directory read as a file: %v", err)
	}
	if _, err := ReadFile(testKind, filepath.Join(dir, "missing")); !os.IsNotExist(err) {
		t.Fatalf("missing file: %v", err)
	}
}

func TestDeriveKeySeparation(t *testing.T) {
	secret := []byte("secret")
	a, err := DeriveKey(secret, []byte("salt"), "label.a", KeySize)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := DeriveKey(secret, []byte("salt"), "label.b", KeySize)
	c, _ := DeriveKey(secret, []byte("other"), "label.a", KeySize)
	if bytes.Equal(a, b) || bytes.Equal(a, c) || len(a) != KeySize {
		t.Fatal("derived keys are not separated by label and salt")
	}
	if _, err := DeriveKey(nil, []byte("salt"), "label.a", KeySize); err == nil {
		t.Fatal("empty secret accepted")
	}
	if _, err := DeriveKey(secret, nil, "", KeySize); err == nil {
		t.Fatal("empty label accepted")
	}
}
