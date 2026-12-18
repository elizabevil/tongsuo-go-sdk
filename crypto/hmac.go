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
	"runtime"
	"unsafe"
)

type HMAC struct {
	ctx    *C.HMAC_CTX
	engine *Engine
	md     *C.EVP_MD
}

func NewHMAC(key []byte, digest DigestAlgo) (*HMAC, error) {
	return NewHMACWithEngine(key, digest, nil)
}

func NewHMACWithEngine(key []byte, digest DigestAlgo, e *Engine) (*HMAC, error) {
	var md *C.EVP_MD = getDigestFunction(digest)
	hmac := &HMAC{ctx: nil, engine: e, md: md}
	hmac.ctx = C.X_HMAC_CTX_new()
	if hmac.ctx == nil {
		return nil, ErrMallocFailure
	}

	var cEngine *C.ENGINE
	if e != nil {
		cEngine = e.Engine()
	}
	var keyPtr unsafe.Pointer
	if len(key) > 0 {
		keyPtr = unsafe.Pointer(&key[0])
	} else {
		// Pass a non-nil pointer with length zero so OpenSSL treats this as an
		// empty HMAC key instead of reusing a previous key.
		var emptyKey byte
		keyPtr = unsafe.Pointer(&emptyKey)
	}
	var eb ErrBuf
	if rc := C.X_HMAC_Init_ex_e(hmac.ctx, keyPtr, C.int(len(key)), md, cEngine,
		(*C.char)(eb.Ptr()), C.size_t(eb.Len())); rc != 1 {
		C.X_HMAC_CTX_free(hmac.ctx)
		return nil, fmt.Errorf("failed to init HMAC_CTX: %w", eb.Err())
	}

	runtime.SetFinalizer(hmac, func(h *HMAC) { h.Close() })
	return hmac, nil
}

func (h *HMAC) Close() {
	if h.ctx != nil {
		C.X_HMAC_CTX_free(h.ctx)
		h.ctx = nil
	}
}

func (h *HMAC) Write(data []byte) (int, error) {
	if len(data) == 0 {
		return 0, nil
	}
	var eb ErrBuf
	if C.X_HMAC_Update_e(h.ctx, (*C.uchar)(unsafe.Pointer(&data[0])), C.size_t(len(data)),
		(*C.char)(eb.Ptr()), C.size_t(eb.Len())) != 1 {
		return 0, fmt.Errorf("failed to update HMAC: %w", eb.Err())
	}
	return len(data), nil
}

func (h *HMAC) Reset() error {
	var eb ErrBuf
	if C.X_HMAC_Init_ex_e(h.ctx, nil, 0, nil, nil,
		(*C.char)(eb.Ptr()), C.size_t(eb.Len())) != 1 {
		return fmt.Errorf("failed to reset HMAC_CTX: %w", eb.Err())
	}
	return nil
}

func (h *HMAC) Final() ([]byte, error) {
	mdLength := C.X_EVP_MD_size(h.md)
	result := make([]byte, mdLength)
	var eb ErrBuf
	if rc := C.X_HMAC_Final_e(h.ctx, (*C.uchar)(unsafe.Pointer(&result[0])),
		(*C.uint)(unsafe.Pointer(&mdLength)),
		(*C.char)(eb.Ptr()), C.size_t(eb.Len())); rc != 1 {
		return nil, fmt.Errorf("failed to final HMAC: %w", eb.Err())
	}
	return result, h.Reset()
}
