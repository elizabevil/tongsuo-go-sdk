package crypto_test

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/elizabevil/tongsuo-go-sdk/v2/crypto"
)

const testDHParamsPEM = `-----BEGIN DH PARAMETERS-----
MIGLAoGBAOjAg5fJ5wWj0SEwMy9PYU91tDkTPmS5hzMn1E7jWC1Teu8OktK+3kfc
l4C9gJzkzGqGiboSFBHoE/391BMijASG1CroLHpK3ARnqPXNehIfHFnP0OQdW3Jf
+/bwJBLNhiGIzk9qgiJrWjkY1rqvirCsJO7JXabGYkUpQD93wCm/AgECAgIArw==
-----END DH PARAMETERS-----
`

func TestDHParameters(t *testing.T) {
	params, err := crypto.LoadDHParametersFromPEM([]byte(testDHParamsPEM))
	if err != nil {
		t.Fatalf("LoadDHParametersFromPEM: %v", err)
	}
	if params == nil || params.GetDH() == nil {
		t.Fatal("loaded DH parameters are nil")
	}
	if _, err := crypto.LoadDHParametersFromPEM(nil); !errors.Is(err, crypto.ErrNoCert) {
		t.Fatalf("LoadDHParametersFromPEM(nil) = %v, want %v", err, crypto.ErrNoCert)
	}
	if _, err := crypto.LoadDHParametersFromPEM([]byte("bad")); err == nil {
		t.Fatal("LoadDHParametersFromPEM accepted invalid input")
	}
}

func TestDeriveSharedSecretMismatch(t *testing.T) {
	ecKey, err := crypto.GenerateECKey(crypto.Prime256v1)
	if err != nil {
		t.Fatalf("GenerateECKey: %v", err)
	}
	otherKey, err := crypto.GenerateECKey(crypto.Secp384r1)
	if err != nil {
		t.Fatalf("GenerateECKey: %v", err)
	}
	if _, err := crypto.DeriveSharedSecret(ecKey, otherKey.Public()); err == nil {
		t.Fatal("DeriveSharedSecret accepted mismatched curves")
	}
}

func TestEngineAndHMACErrors(t *testing.T) {
	var nilEngine *crypto.Engine
	if nilEngine.Engine() != nil {
		t.Fatal("nil Engine returned a non-nil pointer")
	}
	if _, err := crypto.EngineByID("no-such-engine"); err == nil {
		t.Fatal("EngineByID accepted an unknown engine")
	}
	if _, err := crypto.NewHMAC([]byte("k"), crypto.DigestAlgo(9999)); err == nil {
		t.Fatal("NewHMAC accepted an unknown digest")
	}
}

func TestHMACEmptyKey(t *testing.T) {
	h, err := crypto.NewHMAC(nil, crypto.DigestSHA256)
	if err != nil {
		t.Fatalf("NewHMAC(nil, SHA256): %v", err)
	}
	defer h.Close()
	if n, err := h.Write(nil); n != 0 || err != nil {
		t.Fatalf("Write(nil) = (%d, %v)", n, err)
	}
	if err := h.Reset(); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	got, err := h.Final()
	if err != nil {
		t.Fatalf("Final: %v", err)
	}
	mac := hmac.New(sha256.New, nil)
	want := mac.Sum(nil)
	if !bytes.Equal(got, want) {
		t.Fatalf("HMAC(nil key) = %x, want %x", got, want)
	}
}
