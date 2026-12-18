package tongsuogo

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/elizabevil/tongsuo-go-sdk/v2/crypto"
)

func mustRootNoError(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestNewCtxFromFiles(t *testing.T) {
	key, cert := newTestKeyAndCert(t)
	certPEM, err := cert.MarshalPEM()
	mustRootNoError(t, err)
	keyPEM, err := key.MarshalPKCS8PrivateKeyPEM()
	mustRootNoError(t, err)

	dir := t.TempDir()
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "key.pem")
	mustRootNoError(t, os.WriteFile(certFile, certPEM, 0o600))
	mustRootNoError(t, os.WriteFile(keyFile, keyPEM, 0o600))

	ctx, err := NewCtxFromFiles(certFile, keyFile)
	mustRootNoError(t, err)
	if ctx == nil {
		t.Fatal("NewCtxFromFiles returned a nil context")
	}
	if _, err := NewCtxFromFiles(filepath.Join(dir, "missing.pem"), keyFile); err == nil {
		t.Fatal("NewCtxFromFiles accepted a missing certificate file")
	}
	if _, err := NewCtxFromFiles(certFile, filepath.Join(dir, "missing.pem")); err == nil {
		t.Fatal("NewCtxFromFiles accepted a missing key file")
	}
	if _, err := NewCtxFromFiles(certFile, certFile); err == nil {
		t.Fatal("NewCtxFromFiles accepted a certificate as a private key")
	}
}

func TestCtxSettings(t *testing.T) {
	ctx, err := NewCtx()
	mustRootNoError(t, err)

	ctx.SetOptions(NoSSLv3)
	if ctx.GetOptions()&NoSSLv3 == 0 {
		t.Fatal("SetOptions did not set NoSSLv3")
	}
	ctx.ClearOptions(NoSSLv3)
	if ctx.GetOptions()&NoSSLv3 != 0 {
		t.Fatal("ClearOptions did not clear NoSSLv3")
	}
	ctx.SetMode(ReleaseBuffers)
	if ctx.GetMode()&ReleaseBuffers == 0 {
		t.Fatal("SetMode did not set ReleaseBuffers")
	}
	ctx.SetVerifyMode(VerifyNone)
	if ctx.VerifyMode() != VerifyNone {
		t.Fatalf("VerifyMode = %v, want %v", ctx.VerifyMode(), VerifyNone)
	}
	ctx.SetVerifyDepth(4)
	if ctx.GetVerifyDepth() != 4 {
		t.Fatalf("VerifyDepth = %d, want 4", ctx.GetVerifyDepth())
	}
	ctx.SetVerifyCallback(func(ok bool, _ *CertificateStoreCtx) bool { return ok })
	if ctx.GetVerifyCallback() == nil {
		t.Fatal("GetVerifyCallback returned nil after SetVerifyCallback")
	}
	ctx.SetTimeout(2 * time.Minute)
	if ctx.GetTimeout() != 2*time.Minute {
		t.Fatalf("Timeout = %v, want 2m", ctx.GetTimeout())
	}
	if prev := ctx.SessSetCacheSize(64); prev < 0 {
		t.Fatalf("SessSetCacheSize returned %d", prev)
	}
	if ctx.SessGetCacheSize() != 64 {
		t.Fatalf("SessCacheSize = %d, want 64", ctx.SessGetCacheSize())
	}
	ctx.SetSessionCacheMode(SessionCacheBoth)
	ctx.SetTLSExtServernameCallback(nil)
	ctx.SetServerALPNProtos([]string{"h2"})
	mustRootNoError(t, ctx.SetEllipticCurve(crypto.Prime256v1))
	if ctx.GetCertificateStore() == nil {
		t.Fatal("GetCertificateStore returned nil")
	}
}

func TestCtxErrors(t *testing.T) {
	ctx, err := NewCtx()
	mustRootNoError(t, err)

	if err := ctx.SetCipherList("no-such-cipher"); err == nil {
		t.Fatal("SetCipherList accepted an unknown cipher")
	}
	if err := ctx.SetCipherSuites("no-such-suite"); err == nil {
		t.Fatal("SetCipherSuites accepted an unknown suite")
	}
	if err := ctx.LoadVerifyLocations("/nonexistent/tongsuo-ca.pem", ""); err == nil {
		t.Fatal("LoadVerifyLocations accepted a missing file")
	}
	if err := ctx.SetEllipticCurve(crypto.EllipticCurve(9999)); err == nil {
		t.Fatal("SetEllipticCurve accepted an unknown curve")
	}
	if err := ctx.SetSessionID(make([]byte, 100)); err == nil {
		t.Fatal("SetSessionID accepted an oversized session id")
	}
}

func TestCertificateStore(t *testing.T) {
	_, cert := newTestKeyAndCert(t)
	certPEM, err := cert.MarshalPEM()
	mustRootNoError(t, err)

	store, err := NewCertificateStore()
	mustRootNoError(t, err)
	mustRootNoError(t, store.LoadCertificatesFromPEM(certPEM))
	badCert := []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
	if err := store.LoadCertificatesFromPEM(badCert); err == nil {
		t.Fatal("LoadCertificatesFromPEM accepted invalid input")
	}
}

func TestConnAfterClose(t *testing.T) {
	key, cert := newTestKeyAndCert(t)
	serverCtx := newTestServerCtx(t, key, cert)
	client, server, rawClient, rawServer := newHandshakedConns(t, newTestClientCtx(t), serverCtx)
	client.Close()
	server.Close()
	rawClient.Close()
	rawServer.Close()

	if err := client.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if _, err := client.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("Read after Close = %v, want io.EOF", err)
	}
	if _, err := client.Write([]byte("x")); err == nil {
		t.Fatal("Write after Close succeeded")
	}
	if err := client.Handshake(); err == nil {
		t.Fatal("Handshake after Close succeeded")
	}
	if _, err := client.PeerCertificate(); err == nil {
		t.Fatal("PeerCertificate after Close succeeded")
	}
	if _, err := client.PeerCertificateChain(); err == nil {
		t.Fatal("PeerCertificateChain after Close succeeded")
	}
	// The underlying socket is gone after Close, so clearing the deadline is
	// only expected to return an error here.
	if err := client.SetDeadline(time.Time{}); err == nil {
		t.Fatal("SetDeadline on a closed connection succeeded")
	}
	if _, err := client.GetALPNNegotiated(); err == nil {
		t.Fatal("GetALPNNegotiated after Close succeeded")
	}
}
