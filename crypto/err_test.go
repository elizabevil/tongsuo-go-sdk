package crypto

import (
	"sync"
	"testing"
)

// TestLoadPrivateKeyBadPEMConcurrent checks that concurrent failure paths
// never return an empty error.
// Background: the ERR queue is per thread and cgo calls may be scheduled on
// another thread; the error must be captured inside the same C call
// (X_*_e wrappers), otherwise concurrent callers may see an empty error.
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
