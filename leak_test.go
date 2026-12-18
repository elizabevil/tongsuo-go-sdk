package tongsuogo

import (
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/elizabevil/tongsuo-go-sdk/v2/crypto"
)

func countOpenFDs(t *testing.T) int {
	t.Helper()
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skipf("cannot inspect open file descriptors: %v", err)
	}
	return len(fds)
}

func TestNoGoroutineLeakOnConnClose(t *testing.T) {
	key, cert := newTestKeyAndCert(t)
	serverCtx := newTestServerCtx(t, key, cert)
	clientCtx := newTestClientCtx(t)
	runtime.GC()
	base := runtime.NumGoroutine()

	for range 20 {
		client, server, _, _ := newHandshakedConns(t, clientCtx, serverCtx)
		client.Close()
		server.Close()
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		runtime.GC()
		if got := runtime.NumGoroutine(); got <= base+2 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("goroutine count grew from %d to %d", base, runtime.NumGoroutine())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestNoFDLeakOnConnClose(t *testing.T) {
	key, cert := newTestKeyAndCert(t)
	serverCtx := newTestServerCtx(t, key, cert)
	clientCtx := newTestClientCtx(t)
	base := countOpenFDs(t)

	for range 20 {
		client, server, _, _ := newHandshakedConns(t, clientCtx, serverCtx)
		client.Close()
		server.Close()
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		if got := countOpenFDs(t); got <= base+2 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("open file descriptor count grew from %d to %d", base, countOpenFDs(t))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestCryptoObjectsSurviveGC(t *testing.T) {
	key, cert := newTestKeyAndCert(t)
	keyPEM, err := key.MarshalPKCS8PrivateKeyPEM()
	mustRootNoError(t, err)
	certPEM, err := cert.MarshalPEM()
	mustRootNoError(t, err)

	for range 10 {
		runtime.GC()
	}
	if _, err := crypto.LoadPrivateKeyFromPEM(keyPEM); err != nil {
		t.Fatalf("LoadPrivateKeyFromPEM after GC: %v", err)
	}
	loadedCert, err := crypto.LoadCertificateFromPEM(certPEM)
	mustRootNoError(t, err)
	if _, err := loadedCert.PublicKey(); err != nil {
		t.Fatalf("PublicKey after GC: %v", err)
	}
	if _, err := cert.MarshalPEM(); err != nil {
		t.Fatalf("MarshalPEM after GC: %v", err)
	}
	sig, err := key.SignPKCS1v15(crypto.SHA256Method(), []byte("still alive"))
	mustRootNoError(t, err)
	mustRootNoError(t, key.Public().VerifyPKCS1v15(crypto.SHA256Method(), []byte("still alive"), sig))
}
