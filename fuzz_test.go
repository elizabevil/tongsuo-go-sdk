package tongsuogo

import (
	"bytes"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

type fuzzAddr string

func (a fuzzAddr) Network() string { return "fuzz" }
func (a fuzzAddr) String() string  { return string(a) }

type fuzzConn struct{}

func (fuzzConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (fuzzConn) Write(p []byte) (int, error)      { return len(p), nil }
func (fuzzConn) Close() error                     { return nil }
func (fuzzConn) LocalAddr() net.Addr              { return fuzzAddr("local") }
func (fuzzConn) RemoteAddr() net.Addr             { return fuzzAddr("remote") }
func (fuzzConn) SetDeadline(time.Time) error      { return nil }
func (fuzzConn) SetReadDeadline(time.Time) error  { return nil }
func (fuzzConn) SetWriteDeadline(time.Time) error { return nil }

func FuzzSplitPEM(f *testing.F) {
	f.Add([]byte("prefix\n-----BEGIN A-----\nAAAA\n-----END A-----\n"))
	f.Add([]byte(""))
	f.Add([]byte("-----BEGIN-----\n----- END-----\n"))
	if data, err := os.ReadFile("test/certs/sm2-cert.pem"); err == nil {
		f.Add(data)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, block := range SplitPEM(data) {
			// SplitPEM's regex allows spaces or hyphens between the dashes and
			// BEGIN/END, so check the tokens rather than the exact dashes.
			if !bytes.Contains(block, []byte("BEGIN")) || !bytes.Contains(block, []byte("END")) {
				t.Fatalf("SplitPEM returned a malformed block: %q", block)
			}
		}
	})
}

func FuzzSetSession(f *testing.F) {
	f.Add([]byte{1, 2, 3})
	ctx, err := NewCtx()
	if err != nil {
		f.Fatalf("NewCtx: %v", err)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := Client(fuzzConn{}, ctx)
		if err != nil {
			t.Fatalf("Client: %v", err)
		}
		// Invalid session bytes are expected to be rejected.
		_ = c.setSession(data)
		if err := c.Close(); err != nil {
			t.Logf("Close: %v", err)
		}
	})
}
