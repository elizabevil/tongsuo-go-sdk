package crypto

import (
	"errors"
	"sync"
	"testing"
)

// TestErrBufEmptyReturnsSentinel checks that an ErrBuf without captured text
// yields the sentinel error.
func TestErrBufEmptyReturnsSentinel(t *testing.T) {
	var eb ErrBuf
	if eb.HasText() {
		t.Fatal("fresh ErrBuf should be empty")
	}
	if err := eb.Err(); !errors.Is(err, ErrNoOpenSSLError) {
		t.Fatalf("Err() = %v, want %v", err, ErrNoOpenSSLError)
	}
}

// TestLoadPrivateKeyBadPEMConcurrent checks that error messages from concurrent
// failing PEM loads are never empty.
func TestLoadPrivateKeyBadPEMConcurrent(t *testing.T) {
	bad := []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")

	const n = 64
	var wg sync.WaitGroup
	msgs := make(chan string, n)

	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := LoadPrivateKeyFromPEM(bad)
			if err == nil {
				msgs <- "<nil error>"
				return
			}
			msgs <- err.Error()
		}()
	}
	wg.Wait()
	close(msgs)

	for msg := range msgs {
		if msg == "" {
			t.Fatal("empty error message from failed PEM load")
		}
	}
}
