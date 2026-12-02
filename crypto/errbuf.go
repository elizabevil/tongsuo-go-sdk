package crypto

// #include "shim.h"
import "C"

import (
	"errors"
	"unsafe"
)

// ErrBufSize is the buffer size in bytes used to capture OpenSSL error text in one cgo call.
const ErrBufSize = 1024

// ErrBuf holds the OpenSSL error text captured during one cgo call.
//
// The Go scheduler may migrate a cgo call to another OS thread, while
// ERR_get_error reads the current thread's error queue; errors must therefore
// be captured inside the same C call as the operation, with a caller-provided
// buffer (used with the *_e wrappers).
type ErrBuf struct {
	buf [ErrBufSize]byte
}

// Ptr returns the buffer pointer for C wrappers to write the error text into.
func (b *ErrBuf) Ptr() unsafe.Pointer {
	return unsafe.Pointer(&b.buf[0])
}

// Len returns the buffer length.
func (b *ErrBuf) Len() int {
	return len(b.buf)
}

// Err converts the captured text into an error; it falls back to PopError when the text is empty.
func (b *ErrBuf) Err() error {
	if msg := C.GoString((*C.char)(b.Ptr())); msg != "" {
		return errors.New(msg)
	}
	return PopError()
}
