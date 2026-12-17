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
)

type AuthenticatedEncryptionCipherCtx interface {
	EncryptionCipherCtx

	// data passed in to ExtraData() is part of the final output; it is
	// not encrypted itself, but is part of the authenticated data. when
	// decrypting or authenticating, pass back with the decryption
	// context's ExtraData()
	ExtraData(extra []byte) error

	// use after finalizing encryption to get the authenticating tag
	GetTag() ([]byte, error)
}

type AuthenticatedDecryptionCipherCtx interface {
	DecryptionCipherCtx

	// pass in any extra data that was added during encryption with the
	// encryption context's ExtraData()
	ExtraData(extra []byte) error

	// use before finalizing decryption to tell the library what the
	// tag is expected to be
	SetTag(tag []byte) error
}

type authEncryptionCipherCtx struct {
	*encryptionCipherCtx
}

type authDecryptionCipherCtx struct {
	*decryptionCipherCtx
}

func getGCMCipher(blocksize int) (*Cipher, error) {
	var cipherptr *C.EVP_CIPHER
	switch blocksize {
	case 256:
		cipherptr = C.EVP_aes_256_gcm()
	case 192:
		cipherptr = C.EVP_aes_192_gcm()
	case 128:
		cipherptr = C.EVP_aes_128_gcm()
	default:
		return nil, ErrUknownBlockSize
	}
	return &Cipher{ptr: cipherptr}, nil
}

func NewGCMEncryptionCipherCtx(blocksize int, e *Engine, key, iv []byte) (
	AuthenticatedEncryptionCipherCtx, error,
) {
	cipher, err := getGCMCipher(blocksize)
	if err != nil {
		return nil, err
	}
	ctx, err := newEncryptionCipherCtx(cipher, e, key, nil)
	if err != nil {
		return nil, err
	}
	if err := setGCMIV(ctx, iv, false); err != nil {
		return nil, err
	}
	return &authEncryptionCipherCtx{encryptionCipherCtx: ctx}, nil
}

// setGCMIV sets the IV length and applies iv with the direction-specific
// EVP init call.
func setGCMIV(ctx CipherCtx, iv []byte, decrypt bool) error {
	if len(iv) == 0 {
		return nil
	}
	if err := ctx.SetCtrl(C.EVP_CTRL_GCM_SET_IVLEN, len(iv)); err != nil {
		return fmt.Errorf("could not set IV len to %d: %w", len(iv), err)
	}
	var eb ErrBuf
	var ret C.int
	if decrypt {
		ret = C.X_EVP_DecryptInit_ex_e(ctx.Ctx(), nil, nil, nil, (*C.uchar)(&iv[0]),
			(*C.char)(eb.Ptr()), C.size_t(eb.Len()))
	} else {
		ret = C.X_EVP_EncryptInit_ex_e(ctx.Ctx(), nil, nil, nil, (*C.uchar)(&iv[0]),
			(*C.char)(eb.Ptr()), C.size_t(eb.Len()))
	}
	if ret != 1 {
		return fmt.Errorf("failed to apply IV: %w", eb.Err())
	}
	return nil
}

func NewGCMDecryptionCipherCtx(blocksize int, e *Engine, key, iv []byte) (
	AuthenticatedDecryptionCipherCtx, error,
) {
	cipher, err := getGCMCipher(blocksize)
	if err != nil {
		return nil, err
	}
	ctx, err := newDecryptionCipherCtx(cipher, e, key, nil)
	if err != nil {
		return nil, err
	}
	if err := setGCMIV(ctx, iv, true); err != nil {
		return nil, err
	}
	return &authDecryptionCipherCtx{decryptionCipherCtx: ctx}, nil
}

func (ctx *authEncryptionCipherCtx) ExtraData(aad []byte) error {
	if aad == nil {
		return nil
	}
	var outlen C.int
	var eb ErrBuf
	if C.X_EVP_EncryptUpdate_e(ctx.ctx, nil, &outlen, (*C.uchar)(&aad[0]), C.int(len(aad)),
		(*C.char)(eb.Ptr()), C.size_t(eb.Len())) != 1 {
		return fmt.Errorf("failed to add additional authenticated data: %w", eb.Err())
	}
	return nil
}

func (ctx *authDecryptionCipherCtx) ExtraData(aad []byte) error {
	if aad == nil {
		return nil
	}
	var outlen C.int
	var eb ErrBuf
	if C.X_EVP_DecryptUpdate_e(ctx.ctx, nil, &outlen, (*C.uchar)(&aad[0]), C.int(len(aad)),
		(*C.char)(eb.Ptr()), C.size_t(eb.Len())) != 1 {
		return fmt.Errorf("failed to add additional authenticated data: %w", eb.Err())
	}
	return nil
}

func (ctx *authEncryptionCipherCtx) GetTag() ([]byte, error) {
	return ctx.GetCtrlBytes(C.EVP_CTRL_GCM_GET_TAG, GCMTagMaxLen,
		GCMTagMaxLen)
}

func (ctx *authDecryptionCipherCtx) SetTag(tag []byte) error {
	return ctx.SetCtrlBytes(C.EVP_CTRL_GCM_SET_TAG, len(tag), tag)
}
