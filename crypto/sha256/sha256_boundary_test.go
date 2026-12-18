package sha256_test

import (
	"bytes"
	stdsha256 "crypto/sha256"
	"testing"

	tssha256 "github.com/elizabevil/tongsuo-go-sdk/v2/crypto/sha256"
)

func TestEmptyAndReuse(t *testing.T) {
	gotEmpty, err := tssha256.Sum(nil)
	if err != nil {
		t.Fatalf("Sum(nil): %v", err)
	}
	wantEmpty := stdsha256.Sum256(nil)
	if !bytes.Equal(gotEmpty[:], wantEmpty[:]) {
		t.Fatalf("Sum(nil) = %x, want %x", gotEmpty, wantEmpty)
	}
	h, err := tssha256.New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := h.Write(nil); err != nil {
		t.Fatalf("Write(nil): %v", err)
	}
	empty, err := h.Sum()
	if err != nil {
		t.Fatalf("Sum: %v", err)
	}
	if !bytes.Equal(empty[:], wantEmpty[:]) {
		t.Fatalf("empty Sum = %x, want %x", empty, wantEmpty)
	}
	if _, err := h.Write([]byte("abc")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	gotABC, err := h.Sum()
	if err != nil {
		t.Fatalf("Sum(abc): %v", err)
	}
	wantABC := stdsha256.Sum256([]byte("abc"))
	if !bytes.Equal(gotABC[:], wantABC[:]) {
		t.Fatalf("Sum(abc) = %x, want %x", gotABC, wantABC)
	}
	if err := h.Reset(); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if _, err := h.Write([]byte("x")); err != nil {
		t.Fatalf("Write after Reset: %v", err)
	}
	gotX, err := h.Sum()
	if err != nil {
		t.Fatalf("Sum(x): %v", err)
	}
	wantX := stdsha256.Sum256([]byte("x"))
	if !bytes.Equal(gotX[:], wantX[:]) {
		t.Fatalf("Sum after Reset = %x, want %x", gotX, wantX)
	}
	h.Close()
	h.Close()
}
