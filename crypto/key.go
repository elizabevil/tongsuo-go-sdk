// Copyright (C) 2017. See AUTHORS.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package crypto

// #include "shim.h"
import "C"

import (
	"fmt"
	"io"
	"runtime"
	"unsafe"
)

type Method *C.EVP_MD

func SHA1Method() Method {
	return C.X_EVP_sha1()
}

func SHA256Method() Method {
	return C.X_EVP_sha256()
}

func SHA512Method() Method {
	return C.X_EVP_sha512()
}

func SM3Method() Method {
	return C.X_EVP_sm3()
}

// Constants for the various key types.
// Mapping of name -> NID taken from openssl/evp.h
const (
	KeyTypeNone    = NidUndef
	KeyTypeRSA     = NidRsaEncryption
	KeyTypeRSA2    = NidRsa
	KeyTypeDSA     = NidDsa
	KeyTypeDSA1    = NidDsa2
	KeyTypeDSA2    = NidDsaWithSHA
	KeyTypeDSA3    = NidDsaWithSHA1
	KeyTypeDSA4    = NidDsaWithSHA12
	KeyTypeDH      = NidDhKeyAgreement
	KeyTypeDHX     = NidDhpublicnumber
	KeyTypeEC      = NidX962IdEcPublicKey
	KeyTypeHMAC    = NidHmac
	KeyTypeCMAC    = NidCmac
	KeyTypeTLS1PRF = NidTLS1Prf
	KeyTypeHKDF    = NidHkdf
	KeyTypeX25519  = NidX25519
	KeyTypeX448    = NidX448
	KeyTypeED25519 = NidEd25519
	KeyTypeED448   = NidEd448
	KeyTypeSM2     = NidSM2
)

type PublicKey interface {
	// VerifyPKCS1v15 verifies the data signature using PKCS1.15
	VerifyPKCS1v15(method Method, data, sig []byte) error

	// Encrypt encrypts the data using SM2
	Encrypt(data []byte) ([]byte, error)

	// MarshalPKIXPublicKeyPEM converts the public key to PEM-encoded PKIX
	// format
	MarshalPKIXPublicKeyPEM() (pemBlock []byte, err error)

	// MarshalPKIXPublicKeyDER converts the public key to DER-encoded PKIX
	// format
	MarshalPKIXPublicKeyDER() (derBlock []byte, err error)

	// KeyType returns an identifier for what kind of key is represented by this
	// object.
	KeyType() NID

	// BaseType returns an identifier for what kind of key is represented
	// by this object.
	// Keys that share same algorithm but use different legacy formats
	// will have the same BaseType.
	//
	// For example, a key with a `KeyType() == KeyTypeRSA` and a key with a
	// `KeyType() == KeyTypeRSA2` would both have `BaseType() == KeyTypeRSA`.
	BaseType() NID

	EvpPKey() *C.EVP_PKEY
}

type PrivateKey interface {
	PublicKey

	// Public return public key
	Public() PublicKey

	// SignPKCS1v15 signs the data using PKCS1.15
	SignPKCS1v15(method Method, data []byte) ([]byte, error)

	// Decrypt decrypts the data using SM2
	Decrypt(data []byte) ([]byte, error)

	// MarshalPKCS1PrivateKeyPEM converts the private key to PEM-encoded PKCS1
	// format
	MarshalPKCS1PrivateKeyPEM() (pemBlock []byte, err error)

	// MarshalPKCS1PrivateKeyDER converts the private key to DER-encoded PKCS1
	// format
	MarshalPKCS1PrivateKeyDER() (derBlock []byte, err error)

	// MarshalPKCS8PrivateKeyPEM converts the private key to PEM-encoded PKCS8
	// format
	MarshalPKCS8PrivateKeyPEM() (pemBlock []byte, err error)
}

func SupportEd25519() bool {
	return C.X_ED25519_SUPPORT != 0
}

type pKey struct {
	key *C.EVP_PKEY
}

func (key *pKey) EvpPKey() *C.EVP_PKEY { return key.key }

func (key *pKey) KeyType() NID {
	return NID(C.EVP_PKEY_id(key.key))
}

func (key *pKey) BaseType() NID {
	return NID(C.EVP_PKEY_base_id(key.key))
}

func (key *pKey) Public() PublicKey {
	der, err := key.MarshalPKIXPublicKeyDER()
	if err != nil {
		return nil
	}

	pub, err := LoadPublicKeyFromDER(der)
	if err != nil {
		return nil
	}

	return pub
}

func (key *pKey) SignPKCS1v15(method Method, data []byte) ([]byte, error) {
	ctx := C.X_EVP_MD_CTX_new()
	defer C.X_EVP_MD_CTX_free(ctx)
	var eb ErrBuf

	if key.KeyType() == KeyTypeED25519 {
		// do ED specific one-shot sign
		if method != nil || len(data) == 0 {
			return nil, ErrNilParameter
		}

		if C.X_EVP_DigestSignInit_e(ctx, nil, nil, nil, key.key,
			(*C.char)(eb.Ptr()), C.size_t(eb.Len())) != 1 {
			return nil, eb.Err()
		}

		var sigblen C.size_t = C.size_t(C.X_EVP_PKEY_size(key.key))
		sig := make([]byte, sigblen)

		if C.X_EVP_DigestSign_e(ctx, (*C.uchar)(unsafe.Pointer(&sig[0])), &sigblen,
			(*C.uchar)(unsafe.Pointer(&data[0])), C.size_t(len(data)),
			(*C.char)(eb.Ptr()), C.size_t(eb.Len())) != 1 {
			return nil, eb.Err()
		}

		return sig[:sigblen], nil
	}

	if C.X_EVP_DigestSignInit_e(ctx, nil, method, nil, key.key,
		(*C.char)(eb.Ptr()), C.size_t(eb.Len())) != 1 {
		return nil, eb.Err()
	}

	if len(data) > 0 {
		if C.X_EVP_DigestSignUpdate_e(ctx, unsafe.Pointer(&data[0]), C.size_t(len(data)),
			(*C.char)(eb.Ptr()), C.size_t(eb.Len())) != 1 {
			return nil, eb.Err()
		}
	}

	var sigblen C.size_t = C.size_t(C.X_EVP_PKEY_size(key.key))
	sig := make([]byte, sigblen)

	if C.X_EVP_DigestSignFinal_e(ctx, (*C.uchar)(unsafe.Pointer(&sig[0])), &sigblen,
		(*C.char)(eb.Ptr()), C.size_t(eb.Len())) != 1 {
		return nil, eb.Err()
	}

	return sig[:sigblen], nil
}

func (key *pKey) VerifyPKCS1v15(method Method, data, sig []byte) error {
	ctx := C.X_EVP_MD_CTX_new()
	defer C.X_EVP_MD_CTX_free(ctx)
	var eb ErrBuf

	if key.KeyType() == KeyTypeED25519 {
		// do ED specific one-shot sign

		if method != nil || len(data) == 0 || len(sig) == 0 {
			return ErrNilParameter
		}

		if C.X_EVP_DigestVerifyInit_e(ctx, nil, nil, nil, key.key,
			(*C.char)(eb.Ptr()), C.size_t(eb.Len())) != 1 {
			return eb.Err()
		}

		if C.X_EVP_DigestVerify_e(ctx, (*C.uchar)(unsafe.Pointer(&sig[0])), C.size_t(len(sig)),
			(*C.uchar)(unsafe.Pointer(&data[0])), C.size_t(len(data)),
			(*C.char)(eb.Ptr()), C.size_t(eb.Len())) != 1 {
			return eb.Err()
		}

		return nil
	}

	if C.X_EVP_DigestVerifyInit_e(ctx, nil, method, nil, key.key,
		(*C.char)(eb.Ptr()), C.size_t(eb.Len())) != 1 {
		return eb.Err()
	}

	if len(data) > 0 {
		if C.X_EVP_DigestVerifyUpdate_e(ctx, unsafe.Pointer(&data[0]), C.size_t(len(data)),
			(*C.char)(eb.Ptr()), C.size_t(eb.Len())) != 1 {
			return eb.Err()
		}
	}

	if C.X_EVP_DigestVerifyFinal_e(ctx, (*C.uchar)(unsafe.Pointer(&sig[0])), C.size_t(len(sig)),
		(*C.char)(eb.Ptr()), C.size_t(eb.Len())) != 1 {
		return eb.Err()
	}

	return nil
}

func (key *pKey) MarshalPKCS8PrivateKeyPEM() ([]byte, error) {
	if key.key == nil {
		return nil, ErrEmptyKey
	}

	bio := C.BIO_new(C.BIO_s_mem())
	if bio == nil {
		return nil, ErrMallocFailure
	}
	defer C.BIO_free(bio)

	var eb ErrBuf
	if C.X_PEM_write_bio_PKCS8PrivateKey_e(bio, key.key, nil, nil, 0, nil, nil,
		(*C.char)(eb.Ptr()), C.size_t(eb.Len())) != 1 {
		return nil, eb.Err()
	}

	var ptr *C.char
	length := C.X_BIO_get_mem_data(bio, &ptr) //nolint:gocritic // generated cgo wrapper triggers a dupSubExpr false positive
	if length <= 0 {
		return nil, ErrNoData
	}

	result := C.GoBytes(unsafe.Pointer(ptr), C.int(length))
	return result, nil
}

func (key *pKey) Encrypt(data []byte) ([]byte, error) {
	var eb ErrBuf
	ctx := C.X_EVP_PKEY_CTX_new_e(key.key, nil, (*C.char)(eb.Ptr()), C.size_t(eb.Len()))
	if ctx == nil {
		return nil, eb.Err()
	}
	defer C.EVP_PKEY_CTX_free(ctx)

	if C.X_EVP_PKEY_encrypt_init_e(ctx, (*C.char)(eb.Ptr()), C.size_t(eb.Len())) != 1 {
		return nil, eb.Err()
	}

	var dataPtr unsafe.Pointer
	if len(data) > 0 {
		dataPtr = unsafe.Pointer(&data[0])
	}
	var enclen C.size_t
	if C.X_EVP_PKEY_encrypt_e(ctx, nil, &enclen,
		(*C.uchar)(dataPtr), C.size_t(len(data)),
		(*C.char)(eb.Ptr()), C.size_t(eb.Len())) != 1 {
		return nil, eb.Err()
	}

	enc := make([]byte, enclen)

	if C.X_EVP_PKEY_encrypt_e(ctx, (*C.uchar)(unsafe.Pointer(&enc[0])), &enclen,
		(*C.uchar)(dataPtr), C.size_t(len(data)),
		(*C.char)(eb.Ptr()), C.size_t(eb.Len())) != 1 {
		return nil, eb.Err()
	}

	return enc[:enclen], nil
}

func (key *pKey) Decrypt(data []byte) ([]byte, error) {
	ctx := C.EVP_PKEY_CTX_new(key.key, nil)
	if ctx == nil {
		return nil, ErrMallocFailure
	}
	defer C.EVP_PKEY_CTX_free(ctx)

	var eb ErrBuf
	if C.X_EVP_PKEY_decrypt_init_e(ctx, (*C.char)(eb.Ptr()), C.size_t(eb.Len())) != 1 {
		return nil, eb.Err()
	}

	var dataPtr unsafe.Pointer
	if len(data) > 0 {
		dataPtr = unsafe.Pointer(&data[0])
	}
	var declen C.size_t
	if C.X_EVP_PKEY_decrypt_e(ctx, nil, &declen,
		(*C.uchar)(dataPtr), C.size_t(len(data)),
		(*C.char)(eb.Ptr()), C.size_t(eb.Len())) != 1 {
		return nil, eb.Err()
	}

	dec := make([]byte, declen)

	if C.X_EVP_PKEY_decrypt_e(ctx, (*C.uchar)(unsafe.Pointer(&dec[0])), &declen,
		(*C.uchar)(dataPtr), C.size_t(len(data)),
		(*C.char)(eb.Ptr()), C.size_t(eb.Len())) != 1 {
		return nil, eb.Err()
	}

	return dec[:declen], nil
}

func (key *pKey) MarshalPKCS1PrivateKeyPEM() ([]byte, error) {
	bio := C.BIO_new(C.BIO_s_mem())
	if bio == nil {
		return nil, ErrMallocFailure
	}
	defer C.BIO_free(bio)

	// PEM_write_bio_PrivateKey_traditional will use the key-specific PKCS1
	// format if one is available for that key type, otherwise it will encode
	// to a PKCS8 key.
	var eb ErrBuf
	if int(C.X_PEM_write_bio_PrivateKey_traditional_e(bio, key.key, nil, nil,
		C.int(0), nil, nil, (*C.char)(eb.Ptr()), C.size_t(eb.Len()))) != 1 {
		// Ed25519 has no traditional PKCS#1 form on OpenSSL 3.x, so the PKCS8
		// writer is used instead.
		C.ERR_clear_error()
		if int(C.X_PEM_write_bio_PrivateKey_e(bio, key.key, nil, nil,
			C.int(0), nil, nil, (*C.char)(eb.Ptr()), C.size_t(eb.Len()))) != 1 {
			return nil, eb.Err()
		}
	}

	pem, err := io.ReadAll(asAnyBio(bio))
	if err != nil {
		return nil, fmt.Errorf("failed to read bio data: %w", err)
	}

	return pem, nil
}

func (key *pKey) MarshalPKCS1PrivateKeyDER() ([]byte, error) {
	bio := C.BIO_new(C.BIO_s_mem())
	if bio == nil {
		return nil, ErrMallocFailure
	}
	defer C.BIO_free(bio)

	var eb ErrBuf
	if int(C.X_i2d_PrivateKey_bio_e(bio, key.key,
		(*C.char)(eb.Ptr()), C.size_t(eb.Len()))) != 1 {
		return nil, eb.Err()
	}

	ret, err := io.ReadAll(asAnyBio(bio))
	if err != nil {
		return nil, fmt.Errorf("failed to read bio data: %w", err)
	}

	return ret, nil
}

func (key *pKey) MarshalPKIXPublicKeyPEM() ([]byte, error) {
	bio := C.BIO_new(C.BIO_s_mem())
	if bio == nil {
		return nil, ErrMallocFailure
	}
	defer C.BIO_free(bio)

	var eb ErrBuf
	if int(C.X_PEM_write_bio_PUBKEY_e(bio, key.key,
		(*C.char)(eb.Ptr()), C.size_t(eb.Len()))) != 1 {
		return nil, eb.Err()
	}

	ret, err := io.ReadAll(asAnyBio(bio))
	if err != nil {
		return nil, fmt.Errorf("failed to read bio data: %w", err)
	}

	return ret, nil
}

func (key *pKey) MarshalPKIXPublicKeyDER() ([]byte, error) {
	bio := C.BIO_new(C.BIO_s_mem())
	if bio == nil {
		return nil, ErrMallocFailure
	}
	defer C.BIO_free(bio)

	var eb ErrBuf
	if int(C.X_i2d_PUBKEY_bio_e(bio, key.key,
		(*C.char)(eb.Ptr()), C.size_t(eb.Len()))) != 1 {
		return nil, eb.Err()
	}

	ret, err := io.ReadAll(asAnyBio(bio))
	if err != nil {
		return nil, fmt.Errorf("failed to read bio data: %w", err)
	}

	return ret, nil
}

// LoadPrivateKeyFromPEM loads a private key from a PEM-encoded block.
func LoadPrivateKeyFromPEM(pemBlock []byte) (PrivateKey, error) {
	if len(pemBlock) == 0 {
		return nil, ErrNoCert
	}
	bio := C.BIO_new_mem_buf(unsafe.Pointer(&pemBlock[0]),
		C.int(len(pemBlock)))
	if bio == nil {
		return nil, ErrMallocFailure
	}
	defer C.BIO_free(bio)

	var eb ErrBuf
	key := C.X_PEM_read_bio_PrivateKey_e(bio, nil, nil, nil,
		(*C.char)(eb.Ptr()), C.size_t(eb.Len()))
	runtime.KeepAlive(pemBlock)
	if key == nil {
		return nil, eb.Err()
	}

	priKey := &pKey{key: key}
	runtime.SetFinalizer(priKey, func(p *pKey) {
		C.X_EVP_PKEY_free(p.key)
	})

	return priKey, nil
}

// LoadPrivateKeyFromPEMWithPassword loads a private key from a PEM-encoded block.
func LoadPrivateKeyFromPEMWithPassword(pemBlock []byte, password string) (
	PrivateKey, error,
) {
	if len(pemBlock) == 0 {
		return nil, ErrNoKey
	}
	bio := C.BIO_new_mem_buf(unsafe.Pointer(&pemBlock[0]),
		C.int(len(pemBlock)))
	if bio == nil {
		return nil, ErrMallocFailure
	}
	defer C.BIO_free(bio)
	cs := C.CString(password)
	defer C.free(unsafe.Pointer(cs))
	var eb ErrBuf
	key := C.X_PEM_read_bio_PrivateKey_e(bio, nil, nil, unsafe.Pointer(cs),
		(*C.char)(eb.Ptr()), C.size_t(eb.Len()))
	runtime.KeepAlive(pemBlock)
	if key == nil {
		return nil, eb.Err()
	}

	p := &pKey{key: key}
	runtime.SetFinalizer(p, func(p *pKey) {
		C.X_EVP_PKEY_free(p.key)
	})
	return p, nil
}

// LoadPrivateKeyFromDER loads a private key from a DER-encoded block.
func LoadPrivateKeyFromDER(derBlock []byte) (PrivateKey, error) {
	if len(derBlock) == 0 {
		return nil, ErrNoKey
	}
	bio := C.BIO_new_mem_buf(unsafe.Pointer(&derBlock[0]),
		C.int(len(derBlock)))
	if bio == nil {
		return nil, ErrMallocFailure
	}
	defer C.BIO_free(bio)

	var eb ErrBuf
	key := C.X_d2i_PrivateKey_bio_e(bio, nil,
		(*C.char)(eb.Ptr()), C.size_t(eb.Len()))
	runtime.KeepAlive(derBlock)
	if key == nil {
		return nil, eb.Err()
	}

	p := &pKey{key: key}
	runtime.SetFinalizer(p, func(p *pKey) {
		C.X_EVP_PKEY_free(p.key)
	})
	return p, nil
}

// LoadPrivateKeyFromPEMWidthPassword loads a private key from a PEM-encoded block.
// Backwards-compatible with typo
func LoadPrivateKeyFromPEMWidthPassword(pemBlock []byte, password string) (
	PrivateKey, error,
) {
	return LoadPrivateKeyFromPEMWithPassword(pemBlock, password)
}

// LoadPublicKeyFromPEM loads a public key from a PEM-encoded block.
func LoadPublicKeyFromPEM(pemBlock []byte) (PublicKey, error) {
	if len(pemBlock) == 0 {
		return nil, ErrNoPubKey
	}

	bio := C.BIO_new_mem_buf(unsafe.Pointer(&pemBlock[0]), C.int(len(pemBlock)))
	if bio == nil {
		return nil, ErrMallocFailure
	}
	defer C.BIO_free(bio)

	var eb ErrBuf
	key := C.X_PEM_read_bio_PUBKEY_e(bio, nil, nil, nil,
		(*C.char)(eb.Ptr()), C.size_t(eb.Len()))
	runtime.KeepAlive(pemBlock)
	if key == nil {
		return nil, eb.Err()
	}

	p := &pKey{key: key}
	runtime.SetFinalizer(p, func(p *pKey) {
		C.X_EVP_PKEY_free(p.key)
	})

	return p, nil
}

// LoadPublicKeyFromDER loads a public key from a DER-encoded block.
func LoadPublicKeyFromDER(derBlock []byte) (PublicKey, error) {
	if len(derBlock) == 0 {
		return nil, ErrNoPubKey
	}
	bio := C.BIO_new_mem_buf(unsafe.Pointer(&derBlock[0]),
		C.int(len(derBlock)))
	if bio == nil {
		return nil, ErrMallocFailure
	}
	defer C.BIO_free(bio)

	var eb ErrBuf
	key := C.X_d2i_PUBKEY_bio_e(bio, nil,
		(*C.char)(eb.Ptr()), C.size_t(eb.Len()))
	runtime.KeepAlive(derBlock)
	if key == nil {
		return nil, eb.Err()
	}

	p := &pKey{key: key}
	runtime.SetFinalizer(p, func(p *pKey) {
		C.X_EVP_PKEY_free(p.key)
	})
	return p, nil
}

// GenerateRSAKey generates a new RSA private key with an exponent of 65537.
func GenerateRSAKey(bits int) (PrivateKey, error) {
	defaultPubExp := 0x10001

	return GenerateRSAKeyWithExponent(bits, defaultPubExp)
}

// GenerateRSAKeyWithExponent generates a new RSA private key.
func GenerateRSAKeyWithExponent(bits int, exponent int) (PrivateKey, error) {
	var eb ErrBuf
	rsa := C.X_RSA_generate_key_e(C.int(bits), C.ulong(exponent), nil, nil,
		(*C.char)(eb.Ptr()), C.size_t(eb.Len()))
	if rsa == nil {
		return nil, eb.Err()
	}
	key := C.X_EVP_PKEY_new()
	if key == nil {
		return nil, ErrMallocFailure
	}
	if C.X_EVP_PKEY_assign_charp_e(key, C.EVP_PKEY_RSA, (*C.char)(unsafe.Pointer(rsa)),
		(*C.char)(eb.Ptr()), C.size_t(eb.Len())) != 1 {
		C.X_EVP_PKEY_free(key)
		return nil, eb.Err()
	}
	p := &pKey{key: key}
	runtime.SetFinalizer(p, func(p *pKey) {
		C.X_EVP_PKEY_free(p.key)
	})
	return p, nil
}

// EllipticCurve repesents the ASN.1 OID of an elliptic curve.
// see https://www.openssl.org/docs/apps/ecparam.html for a list of implemented curves.
type EllipticCurve int

const (
	// P-256: X9.62/SECG curve over a 256 bit prime field
	Prime256v1 EllipticCurve = C.NID_X9_62_prime256v1
	// P-384: NIST/SECG curve over a 384 bit prime field
	Secp384r1 EllipticCurve = C.NID_secp384r1
	// P-521: NIST/SECG curve over a 521 bit prime field
	Secp521r1 EllipticCurve = C.NID_secp521r1
	// SM2:	GB/T 32918-2017
	SM2Curve EllipticCurve = C.NID_sm2
)

// GenerateECKey generates a new elliptic curve private key on the speicified
// curve.
func GenerateECKey(curve EllipticCurve) (PrivateKey, error) {
	// EVP_PKEY_Q_keygen yields a key of type EVP_PKEY_SM2, which X509_sign can
	// use with SM3; a key generated through EVP_PKEY_CTX(EC) cannot.
	if curve == SM2Curve {
		var ebSM2 ErrBuf
		key := C.X_EVP_PKEY_Q_keygen_sm2_e((*C.char)(ebSM2.Ptr()), C.size_t(ebSM2.Len()))
		if key == nil {
			return nil, ebSM2.Err()
		}
		privKey := &pKey{key: key}
		runtime.SetFinalizer(privKey, func(p *pKey) {
			C.X_EVP_PKEY_free(p.key)
		})
		return privKey, nil
	}

	// Create context for parameter generation
	var eb ErrBuf
	paramCtx := C.X_EVP_PKEY_CTX_new_id_e(C.EVP_PKEY_EC, nil,
		(*C.char)(eb.Ptr()), C.size_t(eb.Len()))
	if paramCtx == nil {
		return nil, eb.Err()
	}
	defer C.EVP_PKEY_CTX_free(paramCtx)

	if int(C.X_EVP_PKEY_paramgen_init_e(paramCtx,
		(*C.char)(eb.Ptr()), C.size_t(eb.Len()))) != 1 {
		return nil, eb.Err()
	}

	// Set curve in EC parameter generation context
	if int(C.X_EVP_PKEY_CTX_set_ec_paramgen_curve_nid_e(paramCtx, C.int(curve),
		(*C.char)(eb.Ptr()), C.size_t(eb.Len()))) != 1 {
		return nil, eb.Err()
	}

	// Create parameter object
	var params *C.EVP_PKEY
	if int(C.X_EVP_PKEY_paramgen_e(paramCtx, &params,
		(*C.char)(eb.Ptr()), C.size_t(eb.Len()))) != 1 { //nolint:gocritic // generated cgo wrapper triggers a dupSubExpr false positive
		return nil, eb.Err()
	}
	defer C.EVP_PKEY_free(params)

	// Create context for the key generation
	keyCtx := C.X_EVP_PKEY_CTX_new_e(params, nil,
		(*C.char)(eb.Ptr()), C.size_t(eb.Len()))
	if keyCtx == nil {
		return nil, eb.Err()
	}
	defer C.EVP_PKEY_CTX_free(keyCtx)

	if int(C.X_EVP_PKEY_keygen_init_e(keyCtx,
		(*C.char)(eb.Ptr()), C.size_t(eb.Len()))) != 1 {
		return nil, eb.Err()
	}

	var key *C.EVP_PKEY
	if int(C.X_EVP_PKEY_keygen_e(keyCtx, &key,
		(*C.char)(eb.Ptr()), C.size_t(eb.Len()))) != 1 { //nolint:gocritic // generated cgo wrapper triggers a dupSubExpr false positive
		return nil, eb.Err()
	}

	privKey := &pKey{key: key}
	runtime.SetFinalizer(privKey, func(p *pKey) {
		C.X_EVP_PKEY_free(p.key)
	})
	return privKey, nil
}

// GenerateED25519Key generates a Ed25519 key
func GenerateED25519Key() (PrivateKey, error) {
	// Key context
	var eb ErrBuf
	keyCtx := C.X_EVP_PKEY_CTX_new_id_e(C.X_EVP_PKEY_ED25519, nil,
		(*C.char)(eb.Ptr()), C.size_t(eb.Len()))
	if keyCtx == nil {
		return nil, eb.Err()
	}
	defer C.EVP_PKEY_CTX_free(keyCtx)

	// Generate the key
	var privKey *C.EVP_PKEY
	if int(C.X_EVP_PKEY_keygen_init_e(keyCtx,
		(*C.char)(eb.Ptr()), C.size_t(eb.Len()))) != 1 {
		return nil, eb.Err()
	}
	if int(C.X_EVP_PKEY_keygen_e(keyCtx, &privKey,
		(*C.char)(eb.Ptr()), C.size_t(eb.Len()))) != 1 { //nolint:gocritic // generated cgo wrapper triggers a dupSubExpr false positive
		return nil, eb.Err()
	}

	p := &pKey{key: privKey}
	runtime.SetFinalizer(p, func(p *pKey) {
		C.X_EVP_PKEY_free(p.key)
	})
	return p, nil
}
