package crypto

import (
	"bytes"
	"encoding/pem"
	"testing"
)

const testEncryptedKeyPEM = `-----BEGIN ENCRYPTED PRIVATE KEY-----
MIH0MF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBC4M+f7A7Kg/sjbGTMa
Z9/hAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQu+xc/RsMSfHRPYTq
3lotpwSBkGscTytJQ3BArsIaxwPuTUAI6IuxoZms/oYVGMiuaYBVK3rDS8e9ALNZ
sZKhDh0YWnUotzrO6ykWriKIh4/JBok+WqSo+afqv2NLYEztWLIVF2SXx1qhNCRK
RUuaAMcsZ03vVbUhdM8hvU/jnC49uiiZGY5D91bDYnFGCk88xq4p4zSsvaZZVJuM
lCSQCd5gAA==
-----END ENCRYPTED PRIVATE KEY-----
`

func roundTripTestKey(t *testing.T, key PrivateKey, method Method) {
	t.Helper()

	pemBlock, err := key.MarshalPKCS8PrivateKeyPEM()
	requireTestNoError(t, err)
	loaded, err := LoadPrivateKeyFromPEM(pemBlock)
	requireTestNoError(t, err)
	if loaded.KeyType() != key.KeyType() {
		t.Fatalf("loaded key type = %v, want %v", loaded.KeyType(), key.KeyType())
	}
	sig, err := loaded.SignPKCS1v15(method, []byte("round trip"))
	requireTestNoError(t, err)
	requireTestNoError(t, key.Public().VerifyPKCS1v15(method, []byte("round trip"), sig))

	pubPEM, err := loaded.MarshalPKIXPublicKeyPEM()
	requireTestNoError(t, err)
	pub, err := LoadPublicKeyFromPEM(pubPEM)
	requireTestNoError(t, err)
	if pub.KeyType() != key.KeyType() {
		t.Fatalf("loaded public key type = %v, want %v", pub.KeyType(), key.KeyType())
	}
	pubDER, err := loaded.MarshalPKIXPublicKeyDER()
	requireTestNoError(t, err)
	pub2, err := LoadPublicKeyFromDER(pubDER)
	requireTestNoError(t, err)
	if pub2.KeyType() != key.KeyType() {
		t.Fatalf("loaded DER public key type = %v, want %v", pub2.KeyType(), key.KeyType())
	}

	block, _ := pem.Decode(pemBlock)
	if block == nil {
		t.Fatal("PKCS8 PEM did not decode")
	}
	derKey, err := LoadPrivateKeyFromDER(block.Bytes)
	requireTestNoError(t, err)
	if derKey.KeyType() != key.KeyType() {
		t.Fatalf("loaded DER key type = %v, want %v", derKey.KeyType(), key.KeyType())
	}

	if key.KeyType() == KeyTypeRSA {
		rsaPEM, err := key.MarshalPKCS1PrivateKeyPEM()
		requireTestNoError(t, err)
		if _, err := LoadPrivateKeyFromPEM(rsaPEM); err != nil {
			t.Fatalf("LoadPrivateKeyFromPEM(PKCS1): %v", err)
		}
		rsaDER, err := key.MarshalPKCS1PrivateKeyDER()
		requireTestNoError(t, err)
		if _, err := LoadPrivateKeyFromDER(rsaDER); err != nil {
			t.Fatalf("LoadPrivateKeyFromDER(PKCS1): %v", err)
		}
	}
}

func TestKeyPEMDERRoundTrip(t *testing.T) {
	ecKey, err := GenerateECKey(Prime256v1)
	requireTestNoError(t, err)
	roundTripTestKey(t, ecKey, SHA256Method())

	sm2Key, err := GenerateECKey(SM2Curve)
	requireTestNoError(t, err)
	roundTripTestKey(t, sm2Key, SM3Method())

	rsaKey, err := GenerateRSAKey(1024)
	requireTestNoError(t, err)
	roundTripTestKey(t, rsaKey, SHA256Method())

	if SupportEd25519() {
		edKey, err := GenerateED25519Key()
		requireTestNoError(t, err)
		roundTripTestKey(t, edKey, nil)
	}
}

func TestEncryptedPrivateKeyPEM(t *testing.T) {
	key, err := LoadPrivateKeyFromPEMWithPassword([]byte(testEncryptedKeyPEM), "testpass")
	requireTestNoError(t, err)
	if key.KeyType() != KeyTypeEC {
		t.Fatalf("key type = %v, want EC", key.KeyType())
	}
	alias, err := LoadPrivateKeyFromPEMWidthPassword([]byte(testEncryptedKeyPEM), "testpass")
	requireTestNoError(t, err)
	if alias.KeyType() != key.KeyType() {
		t.Fatalf("alias key type = %v, want %v", alias.KeyType(), key.KeyType())
	}

	if _, err := LoadPrivateKeyFromPEMWithPassword([]byte(testEncryptedKeyPEM), "wrong"); err == nil {
		t.Fatal("wrong password loaded the encrypted key")
	}
	if _, err := LoadPrivateKeyFromPEMWithPassword(nil, "testpass"); err == nil {
		t.Fatal("empty encrypted key input was accepted")
	}
}

func TestSM2EncryptDecrypt(t *testing.T) {
	key, err := GenerateECKey(SM2Curve)
	requireTestNoError(t, err)
	plain := []byte("hello sm2")
	cipherText, err := key.Public().Encrypt(plain)
	requireTestNoError(t, err)
	decrypted, err := key.Decrypt(cipherText)
	requireTestNoError(t, err)
	if !bytes.Equal(decrypted, plain) {
		t.Fatalf("decrypted = %q, want %q", decrypted, plain)
	}

	if _, err := key.Decrypt([]byte("not a ciphertext")); err == nil {
		t.Fatal("Decrypt accepted invalid ciphertext")
	}
	if _, err := key.Decrypt(nil); err == nil {
		t.Fatal("Decrypt accepted empty input")
	}

	ecKey, err := GenerateECKey(Prime256v1)
	requireTestNoError(t, err)
	if _, err := ecKey.Public().Encrypt(plain); err == nil {
		t.Fatal("Encrypt succeeded with a non-SM2 key")
	}
}

func TestKeyNegativeCases(t *testing.T) {
	if _, err := LoadPrivateKeyFromPEM(nil); err == nil {
		t.Fatal("LoadPrivateKeyFromPEM(nil) succeeded")
	}
	if _, err := LoadPrivateKeyFromDER(nil); err == nil {
		t.Fatal("LoadPrivateKeyFromDER(nil) succeeded")
	}
	if _, err := LoadPublicKeyFromPEM(nil); err == nil {
		t.Fatal("LoadPublicKeyFromPEM(nil) succeeded")
	}
	if _, err := LoadPublicKeyFromDER(nil); err == nil {
		t.Fatal("LoadPublicKeyFromDER(nil) succeeded")
	}
	if _, err := GenerateECKey(EllipticCurve(9999)); err == nil {
		t.Fatal("GenerateECKey accepted an unknown curve")
	}
	if _, err := GenerateRSAKeyWithExponent(8, 65537); err == nil {
		t.Fatal("GenerateRSAKeyWithExponent(8) succeeded")
	}

	if SupportEd25519() {
		key, err := GenerateED25519Key()
		requireTestNoError(t, err)
		if _, err := key.SignPKCS1v15(SHA256Method(), []byte("data")); err == nil {
			t.Fatal("Ed25519 SignPKCS1v15 accepted a digest")
		}
		if err := key.VerifyPKCS1v15(nil, nil, []byte("sig")); err == nil {
			t.Fatal("Ed25519 VerifyPKCS1v15 accepted empty data")
		}
	}
}
