package sm2_test

import (
	"crypto/rand"
	"testing"

	"github.com/elizabevil/tongsuo-go-sdk/v2/crypto"
	"github.com/elizabevil/tongsuo-go-sdk/v2/crypto/sm2"
)

func benchSM2Key(b *testing.B) crypto.PrivateKey {
	b.Helper()
	key, err := crypto.GenerateECKey(crypto.SM2Curve)
	if err != nil {
		b.Fatalf("GenerateECKey: %v", err)
	}
	return key
}

func benchSM2Message(b *testing.B) []byte {
	b.Helper()
	data := make([]byte, 32)
	if _, err := rand.Read(data); err != nil {
		b.Fatalf("rand.Read: %v", err)
	}
	return data
}

func BenchmarkGenerateKey(b *testing.B) {
	b.ReportAllocs()
	for range b.N {
		if _, err := sm2.GenerateKey(); err != nil {
			b.Fatalf("GenerateKey: %v", err)
		}
	}
}

func BenchmarkSign(b *testing.B) {
	key := benchSM2Key(b)
	data := benchSM2Message(b)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, _, err := sm2.Sign(key, data); err != nil {
			b.Fatalf("Sign: %v", err)
		}
	}
}

func BenchmarkVerify(b *testing.B) {
	key := benchSM2Key(b)
	data := benchSM2Message(b)
	r, s, err := sm2.Sign(key, data)
	if err != nil {
		b.Fatalf("Sign: %v", err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if err := sm2.Verify(key.Public(), data, r, s); err != nil {
			b.Fatalf("Verify: %v", err)
		}
	}
}

func BenchmarkSignASN1(b *testing.B) {
	key := benchSM2Key(b)
	data := benchSM2Message(b)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := sm2.SignASN1(key, data); err != nil {
			b.Fatalf("SignASN1: %v", err)
		}
	}
}

func BenchmarkVerifyASN1(b *testing.B) {
	key := benchSM2Key(b)
	data := benchSM2Message(b)
	sig, err := sm2.SignASN1(key, data)
	if err != nil {
		b.Fatalf("SignASN1: %v", err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if err := sm2.VerifyASN1(key.Public(), data, sig); err != nil {
			b.Fatalf("VerifyASN1: %v", err)
		}
	}
}

func BenchmarkEncrypt(b *testing.B) {
	key := benchSM2Key(b)
	data := benchSM2Message(b)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := sm2.Encrypt(key.Public(), data); err != nil {
			b.Fatalf("Encrypt: %v", err)
		}
	}
}

func BenchmarkDecrypt(b *testing.B) {
	key := benchSM2Key(b)
	data := benchSM2Message(b)
	cipherText, err := sm2.Encrypt(key.Public(), data)
	if err != nil {
		b.Fatalf("Encrypt: %v", err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := sm2.Decrypt(key, cipherText); err != nil {
			b.Fatalf("Decrypt: %v", err)
		}
	}
}
