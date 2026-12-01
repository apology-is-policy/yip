package modem

import (
	"bytes"
	"io"
	"testing"
)

func TestCompleteStream(t *testing.T) {
	original := bytes.Repeat([]byte("bit"), 50000)
	var wire bytes.Buffer
	sum, err := Send(&wire, bytes.NewReader(original))
	if err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	if check, err := Receive(&got, bytes.NewReader(wire.Bytes())); err != nil || check != sum || !bytes.Equal(original, got.Bytes()) {
		t.Fatal("stream mismatch", err)
	}
	for _, n := range []int{0, 2, chunk, wire.Len() - 1} {
		if _, err := Receive(io.Discard, bytes.NewReader(wire.Bytes()[:n])); err == nil {
			t.Fatalf("accepted truncated stream at %d", n)
		}
	}
	wire.Bytes()[wire.Len()-1] ^= 1
	if _, err := Receive(io.Discard, &wire); err == nil {
		t.Fatal("accepted incorrect digest")
	}
}
