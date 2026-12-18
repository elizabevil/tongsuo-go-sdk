package crypto_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/elizabevil/tongsuo-go-sdk/v2/crypto"
)

const (
	cipherCtrlCCMSetIVLen = 9
	cipherCtrlCCMGetTag   = 16
	cipherCtrlCCMSetTag   = 17
)

func mustCipherNoError(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestCipherRoundTrip(t *testing.T) {
	modes := []struct {
		name      string
		keySize   int
		ivSize    int
		blockSize int
	}{
		{"AES-128-CBC", 16, 16, 16},
		{"AES-128-CTR", 16, 16, 1},
		{"AES-128-CFB", 16, 16, 1},
		{"AES-128-OFB", 16, 16, 1},
		{"AES-256-CBC", 32, 16, 16},
	}
	plaintext := []byte("the quick brown fox jumps over the lazy dog")
	for _, m := range modes {
		t.Run(m.name, func(t *testing.T) {
			cipher, err := crypto.GetCipherByName(m.name)
			mustCipherNoError(t, err)
			if cipher.KeySize() != m.keySize || cipher.IVSize() != m.ivSize || cipher.BlockSize() != m.blockSize {
				t.Fatalf("sizes = %d/%d/%d, want %d/%d/%d",
					cipher.KeySize(), cipher.IVSize(), cipher.BlockSize(), m.keySize, m.ivSize, m.blockSize)
			}
			if name, err := cipher.ShortName(); err != nil || name == "" {
				t.Fatalf("ShortName = (%q, %v)", name, err)
			}
			byNid, err := crypto.GetCipherByNid(cipher.Nid())
			mustCipherNoError(t, err)
			if byNid.Nid() != cipher.Nid() {
				t.Fatalf("GetCipherByNid(%v) = %v", cipher.Nid(), byNid.Nid())
			}

			key := bytes.Repeat([]byte{0x11}, m.keySize)
			iv := bytes.Repeat([]byte{0x22}, m.ivSize)
			ectx, err := crypto.NewEncryptionCipherCtx(cipher, nil, key, iv)
			mustCipherNoError(t, err)
			if ectx.Ctx() == nil || ectx.Cipher() == nil {
				t.Fatal("encryption context returned nil")
			}
			ct1, err := ectx.EncryptUpdate(plaintext)
			mustCipherNoError(t, err)
			ct2, err := ectx.EncryptFinal()
			mustCipherNoError(t, err)
			ct1 = append(ct1, ct2...)
			ciphertext := ct1

			dctx, err := crypto.NewDecryptionCipherCtx(cipher, nil, key, iv)
			mustCipherNoError(t, err)
			pt1, err := dctx.DecryptUpdate(ciphertext)
			mustCipherNoError(t, err)
			pt2, err := dctx.DecryptFinal()
			mustCipherNoError(t, err)
			if !bytes.Equal(append(pt1, pt2...), plaintext) {
				t.Fatalf("decrypted = %q, want %q", append(pt1, pt2...), plaintext)
			}

			if out, err := ectx.EncryptUpdate(nil); err != nil || out != nil {
				t.Fatalf("EncryptUpdate(nil) = (%v, %v)", out, err)
			}
			if out, err := dctx.DecryptUpdate(nil); err != nil || out != nil {
				t.Fatalf("DecryptUpdate(nil) = (%v, %v)", out, err)
			}
		})
	}
}

func TestCipherNoPadding(t *testing.T) {
	cipher, err := crypto.GetCipherByName("AES-128-CBC")
	mustCipherNoError(t, err)
	key := bytes.Repeat([]byte{0x33}, 16)
	iv := bytes.Repeat([]byte{0x44}, 16)
	plaintext := bytes.Repeat([]byte("0123456789abcdef"), 2)

	ectx, err := crypto.NewEncryptionCipherCtx(cipher, nil, key, iv)
	mustCipherNoError(t, err)
	ectx.SetPadding(false)
	ct, err := ectx.EncryptUpdate(plaintext)
	mustCipherNoError(t, err)
	final, err := ectx.EncryptFinal()
	mustCipherNoError(t, err)
	if len(final) != 0 {
		t.Fatalf("EncryptFinal with padding disabled returned %d bytes", len(final))
	}

	dctx, err := crypto.NewDecryptionCipherCtx(cipher, nil, key, iv)
	mustCipherNoError(t, err)
	dctx.SetPadding(false)
	pt, err := dctx.DecryptUpdate(ct)
	mustCipherNoError(t, err)
	final, err = dctx.DecryptFinal()
	mustCipherNoError(t, err)
	if !bytes.Equal(append(pt, final...), plaintext) {
		t.Fatal("no-padding round trip mismatch")
	}
}

func TestCipherBadPadding(t *testing.T) {
	cipher, err := crypto.GetCipherByName("AES-128-CBC")
	mustCipherNoError(t, err)
	key := bytes.Repeat([]byte{0x55}, 16)
	iv := bytes.Repeat([]byte{0x66}, 16)

	ectx, err := crypto.NewEncryptionCipherCtx(cipher, nil, key, iv)
	mustCipherNoError(t, err)
	ct, err := ectx.EncryptUpdate([]byte("secret message"))
	mustCipherNoError(t, err)
	final, err := ectx.EncryptFinal()
	mustCipherNoError(t, err)
	ct = append(ct, final...)
	ct[len(ct)-1] ^= 0x01

	dctx, err := crypto.NewDecryptionCipherCtx(cipher, nil, key, iv)
	mustCipherNoError(t, err)
	_, updateErr := dctx.DecryptUpdate(ct)
	_, finalErr := dctx.DecryptFinal()
	if updateErr == nil && finalErr == nil {
		t.Fatal("corrupted padding decrypted without error")
	}
}

func TestCipherCCMRoundTrip(t *testing.T) {
	cipher, err := crypto.GetCipherByName("AES-128-CCM")
	mustCipherNoError(t, err)
	key := []byte("0123456789abcdef")
	iv := []byte("0123456789ab")
	plaintext := []byte("hello ccm")
	const tagLen = 12

	ectx, err := crypto.NewEncryptionCipherCtx(cipher, nil, key, nil)
	mustCipherNoError(t, err)
	mustCipherNoError(t, ectx.SetCtrl(cipherCtrlCCMSetIVLen, len(iv)))
	mustCipherNoError(t, ectx.SetCtrl(cipherCtrlCCMSetTag, tagLen))
	mustCipherNoError(t, ectx.SetKeyAndIV(nil, iv))
	ciphertext, err := ectx.EncryptUpdate(plaintext)
	mustCipherNoError(t, err)
	tag, err := ectx.GetCtrlBytes(cipherCtrlCCMGetTag, tagLen, tagLen)
	mustCipherNoError(t, err)

	dctx, err := crypto.NewDecryptionCipherCtx(cipher, nil, key, nil)
	mustCipherNoError(t, err)
	mustCipherNoError(t, dctx.SetCtrl(cipherCtrlCCMSetIVLen, len(iv)))
	mustCipherNoError(t, dctx.SetCtrlBytes(cipherCtrlCCMSetTag, len(tag), tag))
	mustCipherNoError(t, dctx.SetKeyAndIV(nil, iv))
	decrypted, err := dctx.DecryptUpdate(ciphertext)
	mustCipherNoError(t, err)
	final, err := dctx.DecryptFinal()
	mustCipherNoError(t, err)
	if !bytes.Equal(append(decrypted, final...), plaintext) {
		t.Fatalf("decrypted = %q, want %q", append(decrypted, final...), plaintext)
	}
}

func TestCipherControlErrors(t *testing.T) {
	cipher, err := crypto.GetCipherByName("AES-128-CBC")
	mustCipherNoError(t, err)
	key := bytes.Repeat([]byte{0x77}, 16)
	iv := bytes.Repeat([]byte{0x88}, 16)

	if _, err := crypto.NewEncryptionCipherCtx(cipher, nil, []byte{1}, iv); !errors.Is(err, crypto.ErrBadKeySize) {
		t.Fatalf("short key error = %v, want %v", err, crypto.ErrBadKeySize)
	}
	if _, err := crypto.NewEncryptionCipherCtx(cipher, nil, key, []byte{1}); !errors.Is(err, crypto.ErrBadIvSize) {
		t.Fatalf("short IV error = %v, want %v", err, crypto.ErrBadIvSize)
	}
	if _, err := crypto.GetCipherByNid(crypto.NID(0xffffff)); err == nil {
		t.Fatal("GetCipherByNid accepted an unknown NID")
	}
	if _, err := crypto.Nid2ShortName(crypto.NID(0xffffff)); err == nil {
		t.Fatal("Nid2ShortName accepted an unknown NID")
	}

	ctx, err := crypto.NewEncryptionCipherCtx(cipher, nil, key, iv)
	mustCipherNoError(t, err)
	ctx.SetPadding(true)
	if err := ctx.SetCtrl(0xffff, 1); err == nil {
		t.Fatal("SetCtrl accepted an unknown code")
	}
	if err := ctx.SetCtrlBytes(0xffff, 1, []byte{1, 2}); err == nil {
		t.Fatal("SetCtrlBytes accepted an unknown code")
	}
	if _, err := ctx.GetCtrlInt(0xffff, 0); err == nil {
		t.Fatal("GetCtrlInt accepted an unknown code")
	}
	if _, err := ctx.GetCtrlBytes(0xffff, 0, 4); err == nil {
		t.Fatal("GetCtrlBytes accepted an unknown code")
	}
}
