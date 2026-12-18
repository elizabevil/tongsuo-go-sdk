package sm3_test

import (
	"bytes"
	"encoding/hex"
	"hash"
	"testing"

	"github.com/elizabevil/tongsuo-go-sdk/v2/crypto/sm3"
)

func TestEmptyAndStreaming(t *testing.T) {
	const emptySum = "1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b"
	if got := sm3.Sum(nil); hex.EncodeToString(got[:]) != emptySum {
		t.Fatalf("Sum(nil) = %x, want %s", got, emptySum)
	}
	if got := sm3.Sum([]byte{}); hex.EncodeToString(got[:]) != emptySum {
		t.Fatalf("Sum(empty) = %x, want %s", got, emptySum)
	}

	h, err := sm3.New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	var hh hash.Hash = h
	if hh.Size() != sm3.MDSize || hh.BlockSize() != 64 {
		t.Fatalf("Size/BlockSize = %d/%d, want %d/64", hh.Size(), hh.BlockSize(), sm3.MDSize)
	}
	if n, err := h.Write(nil); n != 0 || err != nil {
		t.Fatalf("Write(nil) = (%d, %v), want (0, nil)", n, err)
	}
	if _, err := h.Write([]byte("a")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if _, err := h.Write([]byte("bc")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	abc, err := hex.DecodeString("66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0")
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	prefixed := h.Sum([]byte("prefix"))
	if !bytes.Equal(prefixed[:len("prefix")], []byte("prefix")) {
		t.Fatal("Sum did not preserve the prefix")
	}
	if !bytes.Equal(prefixed[len("prefix"):], abc) {
		t.Fatalf("streaming digest = %x, want %x", prefixed[len("prefix"):], abc)
	}
	if got := h.Sum(nil); !bytes.Equal(got, abc) {
		t.Fatalf("second Sum = %x, want %x", got, abc)
	}

	h.Reset()
	if got := hex.EncodeToString(h.Sum(nil)); got != emptySum {
		t.Fatalf("Sum after Reset = %s, want %s", got, emptySum)
	}
	h.Close()
	h.Close()
}
