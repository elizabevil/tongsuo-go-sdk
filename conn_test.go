package tongsuogo

import (
	"errors"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/tongsuo-project/tongsuo-go-sdk/crypto"
	"github.com/tongsuo-project/tongsuo-go-sdk/internal/future"
)

const (
	// waitTimeout bounds how long a test waits for an asynchronous operation;
	// exceeding it means the operation is stuck.
	waitTimeout = 10 * time.Second

	// wantReadPollInterval is the polling interval of waitWantRead.
	wantReadPollInterval = time.Millisecond

	// testCertValidity is the validity period of the generated test certificate.
	testCertValidity = 24 * time.Hour

	// testReadBufSize is the size of the buffer passed to Conn.Read in tests.
	testReadBufSize = 64

	// testPayload is the application data exchanged by the tests.
	testPayload = "hello"
)

// waitResult receives one value from ch and fails the test when none arrives
// within waitTimeout. ch must be buffered so its producer can exit after the
// test gives up.
func waitResult[T any](t *testing.T, ch <-chan T, timeoutMsg string) T {
	t.Helper()

	select {
	case v := <-ch:
		return v
	case <-time.After(waitTimeout):
		t.Fatal(timeoutMsg)
		var zero T
		return zero
	}
}

// runErr runs cb in a goroutine and returns a buffered channel with its result.
func runErr(cb func() error) <-chan error {
	ch := make(chan error, 1)
	go func() { ch <- cb() }()
	return ch
}

// eofConn is a net.Conn whose Read always reports io.EOF. Only Read is used.
type eofConn struct{ net.Conn }

func (eofConn) Read([]byte) (int, error) { return 0, io.EOF }

// newIdleConn returns a Conn that performs no OpenSSL calls, for exercising the
// error-handling closures on their own.
func newIdleConn() *Conn {
	return &Conn{
		intoSSL: &crypto.ReadBio{},
		fromSSL: &crypto.WriteBio{},
		conn:    eofConn{},
	}
}

// newTestKeyAndCert returns a self-signed P-256 certificate and its key.
func newTestKeyAndCert(t *testing.T) (crypto.PrivateKey, *crypto.Certificate) {
	t.Helper()

	key, err := crypto.GenerateECKey(crypto.Prime256v1)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	cert, err := crypto.NewCertificate(&crypto.CertificateInfo{
		Serial:       big.NewInt(1),
		Expires:      testCertValidity,
		Country:      "CN",
		Organization: "tongsuo-go-sdk test",
		CommonName:   "localhost",
	}, key)
	if err != nil {
		t.Fatalf("new certificate: %v", err)
	}
	if err := cert.Sign(key, crypto.DigestSHA256); err != nil {
		t.Fatalf("sign certificate: %v", err)
	}
	return key, cert
}

// newTestServerCtx returns a server context that presents the given key and
// certificate.
func newTestServerCtx(t *testing.T, key crypto.PrivateKey, cert *crypto.Certificate) *Ctx {
	t.Helper()

	ctx, err := NewCtx()
	if err != nil {
		t.Fatalf("server NewCtx: %v", err)
	}
	if err := ctx.UsePrivateKey(key); err != nil {
		t.Fatalf("UsePrivateKey: %v", err)
	}
	if err := ctx.UseCertificate(cert); err != nil {
		t.Fatalf("UseCertificate: %v", err)
	}
	return ctx
}

// newTestClientCtx returns a client context that does not verify the peer.
func newTestClientCtx(t *testing.T) *Ctx {
	t.Helper()

	ctx, err := NewCtx()
	if err != nil {
		t.Fatalf("client NewCtx: %v", err)
	}
	ctx.SetVerify(VerifyNone, nil)
	return ctx
}

// newTestTCPConns returns a connected pair of TCP connections.
func newTestTCPConns(t *testing.T) (rawClient, rawServer net.Conn) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			accepted <- c
		}
	}()

	rawClient, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	return rawClient, waitResult(t, accepted, "server did not accept the connection")
}

// newTestConns returns a handshaked client/server pair and their TCP connections.
func newTestConns(t *testing.T) (client, server *Conn, rawClient, rawServer net.Conn) {
	t.Helper()

	key, cert := newTestKeyAndCert(t)
	rawClient, rawServer = newTestTCPConns(t)

	server, err := Server(rawServer, newTestServerCtx(t, key, cert))
	if err != nil {
		t.Fatalf("Server: %v", err)
	}
	client, err = Client(rawClient, newTestClientCtx(t))
	if err != nil {
		t.Fatalf("Client: %v", err)
	}

	serverHS := make(chan error, 1)
	clientHS := make(chan error, 1)
	go func() { serverHS <- server.Handshake() }()
	go func() { clientHS <- client.Handshake() }()

	if err := waitResult(t, serverHS, "server handshake did not return"); err != nil {
		t.Fatalf("server handshake: %v", err)
	}
	if err := waitResult(t, clientHS, "client handshake did not return"); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	return client, server, rawClient, rawServer
}

// waitWantRead waits until a reader goroutine holds wantReadFuture on c.
func waitWantRead(t *testing.T, c *Conn) {
	t.Helper()

	deadline := time.Now().Add(waitTimeout)
	for time.Now().Before(deadline) {
		c.mtx.Lock()
		pending := c.wantReadFuture != nil
		c.mtx.Unlock()
		if pending {
			return
		}
		time.Sleep(wantReadPollInterval)
	}
	t.Fatal("no reader is waiting for input")
}

// TestShutdownDoesNotWaitOnPendingRead checks that the close sequence does not
// wait on the future held by a pending Read.
func TestShutdownDoesNotWaitOnPendingRead(t *testing.T) {
	c := newIdleConn()
	c.wantReadFuture = future.NewFuture() // a pending Read that never fires

	cb := c.getErrorHandler(sslResult{
		rv:      sslCallFailed,
		errcode: sslErrorWantRead,
		err:     crypto.ErrNoOpenSSLError,
	}, true)

	err := waitResult(t, runErr(cb), "close sequence waited on the future of a pending Read")
	if err != nil {
		t.Fatalf("close sequence WANT_READ handler: %v", err)
	}
}

// TestPendingReaderRetriesAfterFuture checks that a reader waiting on another
// goroutine's future retries the SSL call once the future fires.
func TestPendingReaderRetriesAfterFuture(t *testing.T) {
	c := newIdleConn()
	pending := future.NewFuture()
	c.wantReadFuture = pending

	cb := c.getErrorHandler(sslResult{
		rv:      sslCallFailed,
		errcode: sslErrorWantRead,
		err:     crypto.ErrNoOpenSSLError,
	}, false)

	pending.Set(nil, nil)
	if err := cb(); !errors.Is(err, errTryAgain) {
		t.Fatalf("handler returned %v, want errTryAgain", err)
	}
}

// TestFillInputBufferEOFDoesNotClose checks that EOF on the underlying
// connection ends fillInputBuffer with io.EOF and leaves the connection open.
func TestFillInputBufferEOFDoesNotClose(t *testing.T) {
	c := newIdleConn()

	err := c.fillInputBuffer()
	if !errors.Is(err, io.EOF) {
		t.Fatalf("fillInputBuffer() = %v, want io.EOF", err)
	}
	if c.isShutdown {
		t.Fatal("fillInputBuffer closed the connection")
	}
}

// TestCloseReleasesPendingRead checks that Close returns while a Read is
// pending and that the pending Read returns as well.
func TestCloseReleasesPendingRead(t *testing.T) {
	client, server, rawClient, rawServer := newTestConns(t)
	defer rawClient.Close()
	defer rawServer.Close()
	defer server.Close()

	readDone := runErr(func() error {
		_, err := client.Read(make([]byte, testReadBufSize))
		return err
	})
	waitWantRead(t, client)

	closeDone := runErr(client.Close)

	// Only the completion of Close and Read is asserted here, not their results.
	waitResult(t, closeDone, "Close blocked by a pending Read")
	waitResult(t, readDone, "pending Read was not released by Close")
}

// TestReadEOFAfterPeerHalfClose checks that a peer closing its write side
// without a close_notify lets the reader drain the buffered data and finish.
func TestReadEOFAfterPeerHalfClose(t *testing.T) {
	client, server, rawClient, rawServer := newTestConns(t)
	defer rawClient.Close()
	defer rawServer.Close()
	defer server.Close()

	if _, err := server.Write([]byte(testPayload)); err != nil {
		t.Fatalf("server write: %v", err)
	}
	tcpServer, ok := rawServer.(*net.TCPConn)
	if !ok {
		t.Fatalf("server connection is %T, want *net.TCPConn", rawServer)
	}
	if err := tcpServer.CloseWrite(); err != nil {
		t.Fatalf("close write: %v", err)
	}

	type readResult struct {
		data []byte
		err  error
	}
	done := make(chan readResult, 1)
	go func() {
		data, err := io.ReadAll(client)
		done <- readResult{data: data, err: err}
	}()

	r := waitResult(t, done, "Read did not return after the peer closed its write side")
	if string(r.data) != testPayload {
		t.Fatalf("data = %q, want %q", r.data, testPayload)
	}
	if r.err != nil {
		t.Fatalf("ReadAll: %v", r.err)
	}
}

// TestHandshakePeerClosedFailsFast checks that Handshake returns an error when
// the peer closes the connection during the handshake.
func TestHandshakePeerClosedFailsFast(t *testing.T) {
	raw, peer := newTestTCPConns(t)
	defer raw.Close()

	client, err := Client(raw, newTestClientCtx(t))
	if err != nil {
		t.Fatalf("Client: %v", err)
	}
	defer client.Close()

	// Closing the peer without a handshake is what the client must detect;
	// an error from closing it is irrelevant here.
	_ = peer.Close()

	handshakeErr := waitResult(t, runErr(client.Handshake),
		"Handshake did not return after the peer closed the connection")
	if handshakeErr == nil {
		t.Fatal("expected handshake failure")
	}
	if strings.TrimSpace(handshakeErr.Error()) == "" {
		t.Fatal("empty error message")
	}
}
