package crypto_test

import (
	"math/big"
	"testing"
	"time"

	"github.com/elizabevil/tongsuo-go-sdk/v2/crypto"
)

func benchKeyAndCert(b *testing.B) (crypto.PrivateKey, *crypto.Certificate) {
	b.Helper()
	key, err := crypto.GenerateECKey(crypto.Prime256v1)
	if err != nil {
		b.Fatalf("GenerateECKey: %v", err)
	}
	cert, err := crypto.NewCertificate(&crypto.CertificateInfo{
		Serial:       big.NewInt(1),
		Expires:      time.Hour,
		Country:      "CN",
		Organization: "benchmark",
		CommonName:   "localhost",
	}, key)
	if err != nil {
		b.Fatalf("NewCertificate: %v", err)
	}
	if err := cert.Sign(key, crypto.DigestSHA256); err != nil {
		b.Fatalf("Sign: %v", err)
	}
	return key, cert
}

func BenchmarkCertGenerateSign(b *testing.B) {
	key, _ := benchKeyAndCert(b)
	info := &crypto.CertificateInfo{
		Serial:       big.NewInt(2),
		Expires:      time.Hour,
		Country:      "CN",
		Organization: "benchmark",
		CommonName:   "localhost",
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		cert, err := crypto.NewCertificate(info, key)
		if err != nil {
			b.Fatalf("NewCertificate: %v", err)
		}
		if err := cert.Sign(key, crypto.DigestSHA256); err != nil {
			b.Fatalf("Sign: %v", err)
		}
	}
}

func BenchmarkCertMarshalPEM(b *testing.B) {
	_, cert := benchKeyAndCert(b)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := cert.MarshalPEM(); err != nil {
			b.Fatalf("MarshalPEM: %v", err)
		}
	}
}

func BenchmarkCertLoadPEM(b *testing.B) {
	_, cert := benchKeyAndCert(b)
	pemBlock, err := cert.MarshalPEM()
	if err != nil {
		b.Fatalf("MarshalPEM: %v", err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := crypto.LoadCertificateFromPEM(pemBlock); err != nil {
			b.Fatalf("LoadCertificateFromPEM: %v", err)
		}
	}
}

func BenchmarkKeyMarshalPKCS8PEM(b *testing.B) {
	key, _ := benchKeyAndCert(b)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := key.MarshalPKCS8PrivateKeyPEM(); err != nil {
			b.Fatalf("MarshalPKCS8PrivateKeyPEM: %v", err)
		}
	}
}

func BenchmarkKeyLoadPKCS8PEM(b *testing.B) {
	key, _ := benchKeyAndCert(b)
	pemBlock, err := key.MarshalPKCS8PrivateKeyPEM()
	if err != nil {
		b.Fatalf("MarshalPKCS8PrivateKeyPEM: %v", err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := crypto.LoadPrivateKeyFromPEM(pemBlock); err != nil {
			b.Fatalf("LoadPrivateKeyFromPEM: %v", err)
		}
	}
}

func BenchmarkECDSASign(b *testing.B) {
	key, _ := benchKeyAndCert(b)
	data := []byte("benchmark ecdsa signing payload")
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := key.SignPKCS1v15(crypto.SHA256Method(), data); err != nil {
			b.Fatalf("SignPKCS1v15: %v", err)
		}
	}
}

func BenchmarkECDSAVerify(b *testing.B) {
	key, _ := benchKeyAndCert(b)
	data := []byte("benchmark ecdsa verify payload")
	sig, err := key.SignPKCS1v15(crypto.SHA256Method(), data)
	if err != nil {
		b.Fatalf("SignPKCS1v15: %v", err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if err := key.Public().VerifyPKCS1v15(crypto.SHA256Method(), data, sig); err != nil {
			b.Fatalf("VerifyPKCS1v15: %v", err)
		}
	}
}

func BenchmarkECDHSharedSecret(b *testing.B) {
	key, _ := benchKeyAndCert(b)
	peer, err := crypto.GenerateECKey(crypto.Prime256v1)
	if err != nil {
		b.Fatalf("GenerateECKey: %v", err)
	}
	peerPub := peer.Public()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := crypto.DeriveSharedSecret(key, peerPub); err != nil {
			b.Fatalf("DeriveSharedSecret: %v", err)
		}
	}
}

func BenchmarkDHLoadParameters(b *testing.B) {
	params := []byte(testDHParamsPEM)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := crypto.LoadDHParametersFromPEM(params); err != nil {
			b.Fatalf("LoadDHParametersFromPEM: %v", err)
		}
	}
}
