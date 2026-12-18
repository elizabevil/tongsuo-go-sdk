package md5_test

import (
	"bytes"
	stdmd5 "crypto/md5"
	"testing"

	tsmd5 "github.com/elizabevil/tongsuo-go-sdk/v2/crypto/md5"
)

func TestEmptyAndReuse(t *testing.T) {
	if got, want := tsmd5.Sum(nil), stdmd5.Sum(nil); got != want {
		t.Fatalf("Sum(nil) = %x, want %x", got, want)
	}
	h, err := tsmd5.New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if h.Size() != tsmd5.MDSize || h.BlockSize() != 64 {
		t.Fatalf("Size/BlockSize = %d/%d", h.Size(), h.BlockSize())
	}
	wantEmpty := stdmd5.Sum(nil)
	if got := h.Sum(nil); !bytes.Equal(got, wantEmpty[:]) {
		t.Fatalf("fresh Sum = %x, want %x", got, wantEmpty)
	}
	if _, err := h.Write([]byte("abc")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	wantABC := stdmd5.Sum([]byte("abc"))
	if got := h.Sum(nil); !bytes.Equal(got, wantABC[:]) {
		t.Fatalf("Sum(abc) = %x, want %x", got, wantABC)
	}
	h.Reset()
	if _, err := h.Write([]byte("x")); err != nil {
		t.Fatalf("Write after Reset: %v", err)
	}
	wantX := stdmd5.Sum([]byte("x"))
	if got := h.Sum(nil); !bytes.Equal(got, wantX[:]) {
		t.Fatalf("Sum after Reset = %x, want %x", got, wantX)
	}
	h.Close()
	h.Close()
}
