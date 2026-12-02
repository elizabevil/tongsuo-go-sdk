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

// DeriveSharedSecret derives a shared secret using a private key and a peer's
// public key.
// The specific algorithm that is used depends on the types of the
// keys, but it is most commonly a variant of Diffie-Hellman.
func DeriveSharedSecret(private PrivateKey, public PublicKey) ([]byte, error) {
	// Create context for the shared secret derivation
	var ebCtx ErrBuf
	dhCtx := C.X_EVP_PKEY_CTX_new_e(private.EvpPKey(), nil,
		(*C.char)(ebCtx.Ptr()), C.size_t(ebCtx.Len()))
	if dhCtx == nil {
		return nil, ebCtx.Err()
	}
	defer C.EVP_PKEY_CTX_free(dhCtx)

	// Initialize the context
	var eb ErrBuf
	if int(C.X_EVP_PKEY_derive_init_e(dhCtx,
		(*C.char)(eb.Ptr()), C.size_t(eb.Len()))) != 1 {
		return nil, eb.Err()
	}

	// Provide the peer's public key
	if int(C.X_EVP_PKEY_derive_set_peer_e(dhCtx, public.EvpPKey(),
		(*C.char)(eb.Ptr()), C.size_t(eb.Len()))) != 1 {
		return nil, eb.Err()
	}

	// Determine how large of a buffer we need for the shared secret
	var buffLen C.size_t
	if int(C.X_EVP_PKEY_derive_e(dhCtx, nil, &buffLen,
		(*C.char)(eb.Ptr()), C.size_t(eb.Len()))) != 1 {
		return nil, eb.Err()
	}

	// Allocate a buffer
	buffer := C.X_OPENSSL_malloc(buffLen)
	if buffer == nil {
		return nil, ErrMallocFailure
	}
	defer C.X_OPENSSL_free(buffer)

	// Derive the shared secret
	if int(C.X_EVP_PKEY_derive_e(dhCtx, (*C.uchar)(buffer), &buffLen,
		(*C.char)(eb.Ptr()), C.size_t(eb.Len()))) != 1 {
		return nil, eb.Err()
	}

	secret := C.GoBytes(buffer, C.int(buffLen))
	return secret, nil
}
