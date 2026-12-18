package tongsuogo

import (
	"bytes"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/elizabevil/tongsuo-go-sdk/v2/crypto"
)

// newHandshakedConns returns a handshaked client/server pair built from the
// provided contexts.
func newHandshakedConns(t testing.TB, clientCtx, serverCtx *Ctx) (client, server *Conn, rawClient, rawServer net.Conn) {
	t.Helper()

	rawClient, rawServer = newTestTCPConns(t)
	var err error
	server, err = Server(rawServer, serverCtx)
	if err != nil {
		t.Fatalf("Server: %v", err)
	}
	client, err = Client(rawClient, clientCtx)
	if err != nil {
		t.Fatalf("Client: %v", err)
	}

	serverHS := runErr(server.Handshake)
	clientHS := runErr(client.Handshake)
	if err := waitResult(t, serverHS, "server handshake did not return"); err != nil {
		t.Fatalf("server handshake: %v", err)
	}
	if err := waitResult(t, clientHS, "client handshake did not return"); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	return client, server, rawClient, rawServer
}

// TestConnInfoAccessors covers the connection metadata accessors.
func TestConnInfoAccessors(t *testing.T) {
	key, cert := newTestKeyAndCert(t)
	serverCtx := newTestServerCtx(t, key, cert)
	clientCtx := newTestClientCtx(t)
	client, server, rawClient, rawServer := newHandshakedConns(t, clientCtx, serverCtx)
	defer rawClient.Close()
	defer rawServer.Close()
	defer server.Close()
	defer client.Close()

	if client.GetCtx() != clientCtx {
		t.Fatal("GetCtx did not return the client context")
	}
	if client.UnderlyingConn() != rawClient {
		t.Fatal("UnderlyingConn did not return the raw connection")
	}
	if client.LocalAddr().String() != rawClient.LocalAddr().String() {
		t.Fatalf("LocalAddr = %v, want %v", client.LocalAddr(), rawClient.LocalAddr())
	}
	if client.RemoteAddr().String() != rawClient.RemoteAddr().String() {
		t.Fatalf("RemoteAddr = %v, want %v", client.RemoteAddr(), rawClient.RemoteAddr())
	}
	// Verification is disabled, so the chain result reports the self-signed
	// server certificate.
	if got := client.VerifyResult(); got != DepthZeroSelfSignedCert {
		t.Fatalf("VerifyResult = %v, want %v", got, DepthZeroSelfSignedCert)
	}
	if client.SessionReused() {
		t.Fatal("fresh connection reports session reuse")
	}

	deadline := time.Now().Add(time.Minute)
	if err := client.SetDeadline(deadline); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	if err := client.SetReadDeadline(deadline); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	if err := client.SetWriteDeadline(deadline); err != nil {
		t.Fatalf("SetWriteDeadline: %v", err)
	}
	zero := time.Time{}
	if err := client.SetDeadline(zero); err != nil {
		t.Fatalf("SetDeadline(zero): %v", err)
	}
	if err := client.SetReadDeadline(zero); err != nil {
		t.Fatalf("SetReadDeadline(zero): %v", err)
	}
	if err := client.SetWriteDeadline(zero); err != nil {
		t.Fatalf("SetWriteDeadline(zero): %v", err)
	}
}

// TestConnPeerCertificates covers the peer certificate chain, hostname
// verification and connection state helpers.
func TestConnPeerCertificates(t *testing.T) {
	key, cert := newTestKeyAndCert(t)
	serverCtx := newTestServerCtx(t, key, cert)
	client, server, rawClient, rawServer := newHandshakedConns(t, newTestClientCtx(t), serverCtx)
	defer rawClient.Close()
	defer rawServer.Close()
	defer server.Close()
	defer client.Close()

	wantPEM, err := cert.MarshalPEM()
	if err != nil {
		t.Fatalf("MarshalPEM: %v", err)
	}
	peer, err := client.PeerCertificate()
	if err != nil {
		t.Fatalf("PeerCertificate: %v", err)
	}
	gotPEM, err := peer.MarshalPEM()
	if err != nil {
		t.Fatalf("PeerCertificate MarshalPEM: %v", err)
	}
	if !bytes.Equal(gotPEM, wantPEM) {
		t.Fatal("PeerCertificate did not return the server certificate")
	}
	if err := client.VerifyHostname("localhost"); err != nil {
		t.Fatalf("VerifyHostname(localhost): %v", err)
	}
	if err := client.VerifyHostname("wrong.example"); err == nil {
		t.Fatal("VerifyHostname accepted a mismatched hostname")
	}

	chain, err := client.PeerCertificateChain()
	if err != nil {
		t.Fatalf("PeerCertificateChain: %v", err)
	}
	if len(chain) == 0 || chain[0] == nil {
		t.Fatal("PeerCertificateChain returned no certificate")
	}
	firstPEM, err := chain[0].MarshalPEM()
	if err != nil {
		t.Fatalf("PeerCertificateChain MarshalPEM: %v", err)
	}
	if !bytes.Equal(firstPEM, wantPEM) {
		t.Fatal("PeerCertificateChain did not start with the server certificate")
	}

	state := client.ConnectionState()
	if state.Certificate == nil || state.CertificateError != nil {
		t.Fatalf("ConnectionState certificate = (%v, %v)", state.Certificate, state.CertificateError)
	}
	if len(state.CertificateChain) == 0 || state.CertificateChainError != nil {
		t.Fatalf("ConnectionState chain = (%v, %v)", state.CertificateChain, state.CertificateChainError)
	}
	if state.SessionReused {
		t.Fatal("ConnectionState reports session reuse on a fresh connection")
	}

	if proto, err := client.GetALPNNegotiated(); err == nil || !errors.Is(err, crypto.ErrNoALPN) {
		t.Fatalf("GetALPNNegotiated = (%q, %v), want ErrNoALPN", proto, err)
	}
	if err := client.setSession([]byte{1, 2, 3}); err == nil {
		t.Fatal("setSession accepted invalid session bytes")
	}
}

// TestConnALPNAndSNI checks ALPN negotiation and SNI configuration before the
// handshake.
func TestConnALPNAndSNI(t *testing.T) {
	key, cert := newTestKeyAndCert(t)
	serverCtx := newTestServerCtx(t, key, cert)
	serverCtx.SetServerALPNProtos([]string{"h2"})
	clientCtx := newTestClientCtx(t)
	if err := clientCtx.SetClientALPNProtos([]string{"h2"}); err != nil {
		t.Fatalf("SetClientALPNProtos: %v", err)
	}

	rawClient, rawServer := newTestTCPConns(t)
	defer rawClient.Close()
	defer rawServer.Close()
	server, err := Server(rawServer, serverCtx)
	if err != nil {
		t.Fatalf("Server: %v", err)
	}
	client, err := Client(rawClient, clientCtx)
	if err != nil {
		t.Fatalf("Client: %v", err)
	}
	if err := client.SetTLSExtHostName("localhost"); err != nil {
		t.Fatalf("SetTLSExtHostName: %v", err)
	}

	serverHS := runErr(server.Handshake)
	clientHS := runErr(client.Handshake)
	if err := waitResult(t, serverHS, "server handshake did not return"); err != nil {
		t.Fatalf("server handshake: %v", err)
	}
	if err := waitResult(t, clientHS, "client handshake did not return"); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	defer server.Close()
	defer client.Close()

	proto, err := client.GetALPNNegotiated()
	if err != nil {
		t.Fatalf("GetALPNNegotiated: %v", err)
	}
	if proto != "h2" {
		t.Fatalf("GetALPNNegotiated = %q, want h2", proto)
	}
}

// TestConnSessionExport checks that a handshaked connection exports a session
// that can be loaded on another connection.
func TestConnSessionExport(t *testing.T) {
	key, cert := newTestKeyAndCert(t)
	serverCtx := newTestServerCtx(t, key, cert)
	clientCtx, err := NewCtxWithVersion(TLSv1_2)
	if err != nil {
		t.Fatalf("NewCtxWithVersion: %v", err)
	}
	clientCtx.SetVerify(VerifyNone, nil)
	client, server, rawClient, rawServer := newHandshakedConns(t, clientCtx, serverCtx)
	defer rawClient.Close()
	defer rawServer.Close()
	defer server.Close()
	defer client.Close()

	session, err := client.GetSession()
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	if len(session) == 0 {
		t.Fatal("GetSession returned an empty session")
	}

	rawClient2, rawServer2 := newTestTCPConns(t)
	defer rawClient2.Close()
	defer rawServer2.Close()
	client2, err := Client(rawClient2, newTestClientCtx(t))
	if err != nil {
		t.Fatalf("Client: %v", err)
	}
	if err := client2.setSession(session); err != nil {
		t.Fatalf("setSession: %v", err)
	}
}

// TestConnReadDeadline checks that an expired read deadline ends a blocked
// Read with an error.
func TestConnReadDeadline(t *testing.T) {
	key, cert := newTestKeyAndCert(t)
	serverCtx := newTestServerCtx(t, key, cert)
	client, server, rawClient, rawServer := newHandshakedConns(t, newTestClientCtx(t), serverCtx)
	defer rawClient.Close()
	defer rawServer.Close()
	defer server.Close()
	defer client.Close()

	if err := client.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	readErr := waitResult(t, runErr(func() error {
		_, err := client.Read(make([]byte, 1))
		return err
	}), "Read did not return after the expired deadline")
	if readErr == nil {
		t.Fatal("Read succeeded after an expired deadline")
	}
	if !strings.Contains(strings.ToLower(readErr.Error()), "timeout") {
		t.Fatalf("Read error = %v, want a timeout", readErr)
	}
}

// TestSplitPEM checks that SplitPEM extracts each PEM block.
func TestSplitPEM(t *testing.T) {
	key, cert := newTestKeyAndCert(t)
	keyPEM, err := key.MarshalPKCS8PrivateKeyPEM()
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKeyPEM: %v", err)
	}
	certPEM, err := cert.MarshalPEM()
	if err != nil {
		t.Fatalf("MarshalPEM: %v", err)
	}
	input := append(append([]byte("prefix\n"), certPEM...), keyPEM...)
	blocks := SplitPEM(input)
	if len(blocks) != 2 {
		t.Fatalf("SplitPEM returned %d blocks, want 2", len(blocks))
	}
	if !bytes.Contains(blocks[0], []byte("CERTIFICATE")) {
		t.Fatal("first block is not a certificate")
	}
	if !bytes.Contains(blocks[1], []byte("PRIVATE KEY")) {
		t.Fatal("second block is not a private key")
	}
	if got := SplitPEM([]byte("no pem block here")); len(got) != 0 {
		t.Fatalf("SplitPEM on plain text returned %d blocks", len(got))
	}
	if got := SplitPEM(nil); len(got) != 0 {
		t.Fatalf("SplitPEM(nil) returned %d blocks", len(got))
	}
}

// TestConcurrentHandshakeErrors checks that concurrent failing handshakes
// return non-empty errors.
func TestConcurrentHandshakeErrors(t *testing.T) {
	const n = 16
	type pending struct {
		conn *Conn
		raw  net.Conn
	}
	clients := make([]pending, 0, n)
	for range n {
		raw, peer := newTestTCPConns(t)
		client, err := Client(raw, newTestClientCtx(t))
		if err != nil {
			t.Fatalf("Client: %v", err)
		}
		if err := peer.Close(); err != nil {
			t.Fatalf("close peer: %v", err)
		}
		clients = append(clients, pending{conn: client, raw: raw})
	}

	var wg sync.WaitGroup
	errs := make(chan error, n)
	for _, p := range clients {
		wg.Go(func() {
			errs <- p.conn.Handshake()
		})
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		if err == nil {
			t.Fatal("handshake succeeded after the peer closed the connection")
		}
		if strings.TrimSpace(err.Error()) == "" {
			t.Fatal("empty handshake error")
		}
	}
	// The handshake failed on every connection; closing the raw sockets is
	// best-effort.
	for _, p := range clients {
		_ = p.raw.Close()
	}
}
