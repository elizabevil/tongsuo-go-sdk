package crypto

// #include "shim.h"
import "C"

import (
	"errors"
	"unsafe"
)

// ErrBufSize is the size in bytes of the buffer that captures OpenSSL error text
// during a single cgo call.
const ErrBufSize = 1024

// ErrBuf holds the OpenSSL error text captured during a single cgo call.
// The text must be captured inside the C wrapper that performed the operation,
// because ERR_get_error reads the calling thread's queue and a cgo call may run
// on another thread.
type ErrBuf struct {
	buf [ErrBufSize]byte
}

// Ptr returns the buffer pointer the C wrapper writes the error text to.
func (b *ErrBuf) Ptr() unsafe.Pointer {
	return unsafe.Pointer(&b.buf[0])
}

// Len returns the buffer length.
func (b *ErrBuf) Len() int {
	return len(b.buf)
}

// Err converts the captured text into an error; it falls back to PopError when the
// text is empty.
func (b *ErrBuf) Err() error {
	if msg := C.GoString((*C.char)(b.Ptr())); msg != "" {
		return errors.New(msg)
	}
	return PopError()
}
