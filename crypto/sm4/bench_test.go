package sm4_test

import (
	"crypto/cipher"
	"crypto/rand"
	"testing"

	tssm4 "github.com/elizabevil/tongsuo-go-sdk/v2/crypto/sm4"
)

func benchSM4Block(b *testing.B, key []byte) cipher.Block {
	b.Helper()
	block, err := tssm4.NewCipher(key)
	if err != nil {
		b.Fatalf("NewCipher: %v", err)
	}
	return block
}

func benchSM4Bytes(b *testing.B, size int) (key, iv, data []byte) {
	b.Helper()
	key = make([]byte, 16)
	iv = make([]byte, 16)
	data = make([]byte, size)
	for _, buf := range [][]byte{key, iv, data} {
		if _, err := rand.Read(buf); err != nil {
			b.Fatalf("rand.Read: %v", err)
		}
	}
	return key, iv, data
}

func BenchmarkNewCipher(b *testing.B) {
	key, _, _ := benchSM4Bytes(b, 16)
	b.ReportAllocs()
	for range b.N {
		if _, err := tssm4.NewCipher(key); err != nil {
			b.Fatalf("NewCipher: %v", err)
		}
	}
}

func BenchmarkCBCEncrypt(b *testing.B) {
	key, iv, data := benchSM4Bytes(b, 4096)
	block := benchSM4Block(b, key)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		out := make([]byte, len(data))
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, data)
	}
}

func BenchmarkCBCDecrypt(b *testing.B) {
	key, iv, data := benchSM4Bytes(b, 4096)
	block := benchSM4Block(b, key)
	ct := make([]byte, len(data))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, data)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		out := make([]byte, len(data))
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, ct)
	}
}

func BenchmarkGCMEncrypt(b *testing.B) {
	key, _, data := benchSM4Bytes(b, 4096)
	block := benchSM4Block(b, key)
	aead, err := cipher.NewGCM(block)
	if err != nil {
		b.Fatalf("NewGCM: %v", err)
	}
	nonce := make([]byte, aead.NonceSize())
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		aead.Seal(nil, nonce, data, nil)
	}
}

func BenchmarkGCMDecrypt(b *testing.B) {
	key, _, data := benchSM4Bytes(b, 4096)
	block := benchSM4Block(b, key)
	aead, err := cipher.NewGCM(block)
	if err != nil {
		b.Fatalf("NewGCM: %v", err)
	}
	nonce := make([]byte, aead.NonceSize())
	cipherText := aead.Seal(nil, nonce, data, nil)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := aead.Open(nil, nonce, cipherText, nil); err != nil {
			b.Fatalf("Open: %v", err)
		}
	}
}
