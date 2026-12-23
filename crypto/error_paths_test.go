package crypto

import (
	"errors"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"
)

const testBadPEM = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
const testBadPublicKeyPEM = "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"

func requireTestError(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected an error, got nil")
	}
	if strings.TrimSpace(err.Error()) == "" {
		t.Fatal("error message is empty")
	}
}

func requireTestErrorContains(t *testing.T, err error, want string) {
	t.Helper()
	requireTestError(t, err)
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("error = %q, want substring %q", err, want)
	}
}

func requireTestErrorWithout(t *testing.T, err error, unwanted ...string) {
	t.Helper()
	requireTestError(t, err)
	for _, s := range unwanted {
		if strings.Contains(err.Error(), s) {
			t.Fatalf("error = %q contains stale text %q", err, s)
		}
	}
}

func newErrorTestKeyAndCert(t *testing.T) (PrivateKey, *Certificate) {
	t.Helper()

	key, err := GenerateECKey(Prime256v1)
	if err != nil {
		t.Fatalf("GenerateECKey: %v", err)
	}
	certKey, err := GenerateECKey(Prime256v1)
	if err != nil {
		t.Fatalf("GenerateECKey: %v", err)
	}
	cert, err := NewCertificate(&CertificateInfo{
		Serial:       big.NewInt(1),
		Expires:      time.Hour,
		Country:      "CN",
		Organization: "tongsuo-go-sdk test",
		CommonName:   "localhost",
	}, certKey)
	if err != nil {
		t.Fatalf("NewCertificate: %v", err)
	}
	if err := cert.Sign(certKey, DigestSHA256); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	return key, cert
}

// TestErrBufWithText checks that captured error text is reported by Err.
func TestErrBufWithText(t *testing.T) {
	var eb ErrBuf
	if eb.HasText() {
		t.Fatal("fresh ErrBuf should be empty")
	}
	copy(eb.buf[:], "bad decrypt")
	if !eb.HasText() {
		t.Fatal("ErrBuf with text should report HasText")
	}
	err := eb.Err()
	if err == nil || errors.Is(err, ErrNoOpenSSLError) {
		t.Fatalf("Err() = %v, want captured text error", err)
	}
	if err.Error() != "bad decrypt" {
		t.Fatalf("Err() = %q, want captured text", err.Error())
	}
}

// TestErrorPathsKeyAndCertDetail checks that failing key and certificate
// wrappers capture the OpenSSL error detail.
func TestErrorPathsKeyAndCertDetail(t *testing.T) {
	key, cert := newErrorTestKeyAndCert(t)

	cases := []struct {
		name string
		call func() error
		want string
	}{
		{"private key PEM", func() error {
			_, err := LoadPrivateKeyFromPEM([]byte(testBadPEM))
			return err
		}, "routines"},
		{"private key with password", func() error {
			_, err := LoadPrivateKeyFromPEMWidthPassword([]byte(testBadPEM), "pw")
			return err
		}, "routines"},
		{"private key DER", func() error {
			_, err := LoadPrivateKeyFromDER([]byte{1, 2, 3})
			return err
		}, "routines"},
		{"public key PEM", func() error {
			_, err := LoadPublicKeyFromPEM([]byte(testBadPublicKeyPEM))
			return err
		}, "routines"},
		{"public key DER", func() error {
			_, err := LoadPublicKeyFromDER([]byte{1, 2, 3})
			return err
		}, "routines"},
		{"certificate PEM", func() error {
			_, err := LoadCertificateFromPEM([]byte(testBadPEM))
			return err
		}, "routines"},
		{"DH params PEM", func() error {
			_, err := LoadDHParametersFromPEM([]byte(testBadPEM))
			return err
		}, "routines"},
		{"RSA small key", func() error {
			_, err := GenerateRSAKey(8)
			return err
		}, "routines"},
		{"EC decrypt", func() error {
			_, err := key.Decrypt([]byte("data"))
			return err
		}, "routines"},
		{"certificate extension", func() error {
			return cert.AddExtension(NidBasicConstraints, "bad-value")
		}, "routines"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			requireTestErrorContains(t, tc.call(), tc.want)
		})
	}
}

// TestErrorPathsLookupDetail checks the failing lookup and cipher paths.
func TestErrorPathsLookupDetail(t *testing.T) {
	cases := []struct {
		name string
		call func() error
		want string
	}{
		{"file load", func() error {
			_, err := LoadPEMFromFile("/nonexistent/tongsuo-test.pem")
			return err
		}, "failed to open file"},
		{"file save", func() error {
			return SavePEMToFile([]byte("x"), "/nonexistent-dir/tongsuo-test.pem")
		}, "failed to create file"},
		{"cipher by name", func() error {
			_, err := GetCipherByName("no-such-cipher")
			return err
		}, "cipher not found"},
		{"digest by name", func() error {
			_, err := GetDigestByName("no-such-digest")
			return err
		}, "unsupported digest"},
		{"engine by id", func() error {
			_, err := EngineByID("no-such-engine")
			return err
		}, "engine not found"},
		{"nil cipher context", func() error {
			_, err := NewEncryptionCipherCtx(nil, nil, nil, nil)
			return err
		}, "nil parameter"},
		{"GCM bad block size", func() error {
			_, err := NewGCMEncryptionCipherCtx(512, nil, make([]byte, 16), make([]byte, 12))
			return err
		}, "unknown block size"},
		{"GCM short key", func() error {
			_, err := NewGCMEncryptionCipherCtx(128, nil, make([]byte, 3), make([]byte, 12))
			return err
		}, "bad key size"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			requireTestErrorContains(t, tc.call(), tc.want)
		})
	}
}

// TestFailedCallDoesNotReusePreviousError checks that an error left on the
// thread's OpenSSL queue by an earlier call is not captured by a later call.
func TestFailedCallDoesNotReusePreviousError(t *testing.T) {
	_, err := EngineByID("no-such-engine")
	requireTestError(t, err)

	_, err = LoadCertificateFromPEM([]byte(testBadPEM))
	requireTestErrorContains(t, err, "no start line")
	requireTestErrorWithout(t, err, "DSO", "engine")

	key, _ := newErrorTestKeyAndCert(t)
	err = key.Public().VerifyPKCS1v15(SM3Method(), []byte("data"), []byte{1, 2, 3})
	requireTestErrorWithout(t, err, "DSO", "engine")
}

type concurrentErrorCase struct {
	name string
	want string
	call func() error
}

func concurrentErrorCases(key PrivateKey) []concurrentErrorCase {
	return []concurrentErrorCase{
		{"cert PEM", "no start line", func() error {
			_, err := LoadCertificateFromPEM([]byte(testBadPEM))
			return err
		}},
		{"key DER", "not enough data", func() error {
			_, err := LoadPrivateKeyFromDER([]byte{1, 2, 3})
			return err
		}},
		{"RSA small", "key size too small", func() error {
			_, err := GenerateRSAKey(8)
			return err
		}},
		{"EC decrypt", "operation not supported", func() error {
			_, err := key.Decrypt([]byte("data"))
			return err
		}},
		{"key PEM", "DECODER", func() error {
			_, err := LoadPrivateKeyFromPEM([]byte(testBadPEM))
			return err
		}},
		{"HMAC init", "HMAC_CTX", func() error {
			_, err := NewHMAC([]byte("k"), DigestAlgo(9999))
			return err
		}},
		{"cipher ctrl", "failed to set code", func() error {
			cipher, err := GetCipherByName("AES-128-CBC")
			if err != nil {
				return err
			}
			ctx, err := NewEncryptionCipherCtx(cipher, nil, make([]byte, 16), make([]byte, 16))
			if err != nil {
				return err
			}
			return ctx.SetCtrl(0xffff, 0)
		}},
		{"GCM short key", "bad key size", func() error {
			_, err := NewGCMEncryptionCipherCtx(128, nil, make([]byte, 3), make([]byte, 12))
			return err
		}},
	}
}

// TestConcurrentErrorTextIsolation checks that concurrent failing calls on
// shared cgo threads report only their own OpenSSL error text.
func TestConcurrentErrorTextIsolation(t *testing.T) {
	key, _ := newErrorTestKeyAndCert(t)
	cases := concurrentErrorCases(key)
	const workers = 32
	type result struct {
		name string
		msg  string
	}
	results := make(chan result, len(cases)*workers)
	var wg sync.WaitGroup
	for _, tc := range cases {
		for range workers {
			wg.Go(func() {
				err := tc.call()
				if err == nil {
					results <- result{name: tc.name, msg: "<nil error>"}
					return
				}
				results <- result{name: tc.name, msg: err.Error()}
			})
		}
	}
	wg.Wait()
	close(results)

	for got := range results {
		for _, tc := range cases {
			if got.name == tc.name {
				if !strings.Contains(got.msg, tc.want) {
					t.Errorf("%s error = %q, want substring %q", got.name, got.msg, tc.want)
				}
				continue
			}
			if strings.Contains(got.msg, tc.want) {
				t.Errorf("%s error = %q contains %s error text %q", got.name, got.msg, tc.name, tc.want)
			}
		}
	}
}
