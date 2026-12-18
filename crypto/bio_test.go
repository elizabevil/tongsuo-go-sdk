package crypto

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

// BIO control command values from OpenSSL's bio.h.
const (
	bioCtrlPending  = 10
	bioCtrlFlush    = 11
	bioCtrlDup      = 12
	bioCtrlWPending = 13
)

type shortWriter struct {
	n   int
	err error
}

func (w shortWriter) Write(p []byte) (int, error) {
	if w.n > len(p) {
		return len(p), w.err
	}
	return w.n, w.err
}

type errReader struct {
	data string
	off  int
	err  error
}

func (r *errReader) Read(p []byte) (int, error) {
	if r.off >= len(r.data) {
		return 0, r.err
	}
	n := copy(p, r.data[r.off:])
	r.off += n
	if r.off < len(r.data) {
		return n, nil
	}
	return n, r.err
}

func TestWriteBioCallbacks(t *testing.T) {
	wb := &WriteBio{}
	bio := wb.MakeCBIO()
	defer wb.Disconnect(bio)
	ab := asAnyBio(bio)

	if n, err := ab.Write([]byte("hello")); err != nil || n != 5 {
		t.Fatalf("Write = (%d, %v), want (5, nil)", n, err)
	}
	if n, err := ab.Write(nil); err != nil || n != 0 {
		t.Fatalf("Write(empty) = (%d, %v), want (0, nil)", n, err)
	}
	if got := go_write_bio_ctrl(bio, bioCtrlWPending, 0, nil); got != 5 {
		t.Fatalf("BIO_CTRL_WPENDING = %d, want 5", got)
	}
	if got := writeBioPending(bio); got != 5 {
		t.Fatalf("writeBioPending = %d, want 5", got)
	}
	if got := go_write_bio_ctrl(bio, bioCtrlFlush, 0, nil); got != 1 {
		t.Fatalf("BIO_CTRL_FLUSH = %d, want 1", got)
	}
	if got := go_write_bio_ctrl(bio, bioCtrlDup, 0, nil); got != 1 {
		t.Fatalf("BIO_CTRL_DUP = %d, want 1", got)
	}
	if got := go_write_bio_ctrl(bio, 0, 0, nil); got != 0 {
		t.Fatalf("unknown ctrl = %d, want 0", got)
	}
	if got := go_write_bio_write(bio, nil, 1); got != -1 {
		t.Fatalf("go_write_bio_write(nil data) = %d, want -1", got)
	}
	if got := go_write_bio_write(bio, nil, -1); got != -1 {
		t.Fatalf("go_write_bio_write(negative size) = %d, want -1", got)
	}
}

func TestWriteBioWriteTo(t *testing.T) {
	wb := &WriteBio{}
	bio := wb.MakeCBIO()
	defer wb.Disconnect(bio)
	ab := asAnyBio(bio)
	if _, err := ab.Write([]byte("hello")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	var out bytes.Buffer
	n, err := wb.WriteTo(&out)
	if err != nil || n != 5 || out.String() != "hello" {
		t.Fatalf("WriteTo = (%d, %v, %q), want (5, nil, hello)", n, err, out.String())
	}
	if n, err := wb.WriteTo(&out); err != nil || n != 0 {
		t.Fatalf("WriteTo(empty) = (%d, %v), want (0, nil)", n, err)
	}

	if _, err := ab.Write([]byte("abcdef")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	writeErr := errors.New("short write")
	n, err = wb.WriteTo(shortWriter{n: 2, err: writeErr})
	if n != 2 || !errors.Is(err, writeErr) {
		t.Fatalf("WriteTo(short) = (%d, %v), want (2, %v)", n, err, writeErr)
	}
	if string(wb.buf) != "cdef" {
		t.Fatalf("buffer after short write = %q, want cdef", wb.buf)
	}
	if n, err := wb.WriteTo(&bytes.Buffer{}); err != nil || n != 4 {
		t.Fatalf("WriteTo(drain) = (%d, %v), want (4, nil)", n, err)
	}

	wb.SetRelease(true)
	if _, err := ab.Write([]byte("x")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if n, err := wb.WriteTo(&bytes.Buffer{}); err != nil || n != 1 {
		t.Fatalf("WriteTo(release) = (%d, %v), want (1, nil)", n, err)
	}
	if wb.buf != nil {
		t.Fatal("buffer was not released after draining")
	}
}

func TestWriteBioDisconnect(t *testing.T) {
	wb := &WriteBio{}
	bio := wb.MakeCBIO()

	other := &WriteBio{}
	other.Disconnect(bio)
	if loadWritePtr(bio) != wb {
		t.Fatal("Disconnect from another instance removed the mapping")
	}
	wb.Disconnect(bio)
	if loadWritePtr(bio) != nil {
		t.Fatal("mapping still present after Disconnect")
	}
	if got := writeBioPending(bio); got != 0 {
		t.Fatalf("writeBioPending after Disconnect = %d, want 0", got)
	}
	if _, err := asAnyBio(bio).Write([]byte("x")); err == nil {
		t.Fatal("Write after Disconnect succeeded")
	}
}

func TestReadBioCallbacks(t *testing.T) {
	rb := &ReadBio{}
	bio := rb.MakeCBIO()
	defer rb.Disconnect(bio)
	ab := asAnyBio(bio)

	if n, err := ab.Read(nil); n != 0 || err != nil {
		t.Fatalf("Read(empty) = (%d, %v), want (0, nil)", n, err)
	}
	if got := go_read_bio_read(bio, nil, 0); got != -1 {
		t.Fatalf("go_read_bio_read on empty BIO = %d, want -1", got)
	}
	if got := go_read_bio_read(bio, nil, -1); got != -1 {
		t.Fatalf("go_read_bio_read(negative size) = %d, want -1", got)
	}
	if got := go_read_bio_ctrl(bio, bioCtrlPending, 0, nil); got != 0 {
		t.Fatalf("BIO_CTRL_PENDING = %d, want 0", got)
	}
	if got := go_read_bio_ctrl(bio, bioCtrlFlush, 0, nil); got != 1 {
		t.Fatalf("BIO_CTRL_FLUSH = %d, want 1", got)
	}
	if got := go_read_bio_ctrl(bio, bioCtrlDup, 0, nil); got != 1 {
		t.Fatalf("BIO_CTRL_DUP = %d, want 1", got)
	}
	if got := go_read_bio_ctrl(bio, 0, 0, nil); got != 0 {
		t.Fatalf("unknown ctrl = %d, want 0", got)
	}

	if n, err := rb.ReadFromOnce(strings.NewReader("hello")); err != nil || n != 5 {
		t.Fatalf("ReadFromOnce = (%d, %v), want (5, nil)", n, err)
	}
	if got := readBioPending(bio); got != 5 {
		t.Fatalf("readBioPending = %d, want 5", got)
	}
	if got := go_read_bio_ctrl(bio, bioCtrlPending, 0, nil); got != 5 {
		t.Fatalf("BIO_CTRL_PENDING = %d, want 5", got)
	}
	if got := go_read_bio_read(bio, nil, 0); got != 5 {
		t.Fatalf("go_read_bio_read(pending) = %d, want 5", got)
	}
	buf := make([]byte, 3)
	n, err := ab.Read(buf)
	if err != nil || n != 3 || string(buf[:n]) != "hel" {
		t.Fatalf("Read = (%d, %v, %q), want (3, nil, hel)", n, err, buf[:n])
	}
	buf = make([]byte, 8)
	n, err = ab.Read(buf)
	if err != nil || n != 2 || string(buf[:n]) != "lo" {
		t.Fatalf("Read = (%d, %v, %q), want (2, nil, lo)", n, err, buf[:n])
	}
	if got := go_read_bio_read(bio, nil, 0); got != -1 {
		t.Fatalf("go_read_bio_read(empty, not EOF) = %d, want -1", got)
	}
}

func TestReadBioEOFAndRelease(t *testing.T) {
	rb := &ReadBio{}
	bio := rb.MakeCBIO()
	defer rb.Disconnect(bio)
	ab := asAnyBio(bio)

	if _, err := rb.ReadFromOnce(strings.NewReader("z")); err != nil {
		t.Fatalf("ReadFromOnce: %v", err)
	}
	if _, err := ab.Read(make([]byte, 1)); err != nil {
		t.Fatalf("Read: %v", err)
	}
	rb.MarkEOF()
	if n, err := ab.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("Read after MarkEOF = (%d, %v), want (0, io.EOF)", n, err)
	}
	if got := go_read_bio_read(bio, nil, 0); got != 0 {
		t.Fatalf("go_read_bio_read(EOF) = %d, want 0", got)
	}

	rb.SetRelease(true)
	if _, err := rb.ReadFromOnce(strings.NewReader("z")); err != nil {
		t.Fatalf("ReadFromOnce: %v", err)
	}
	if _, err := ab.Read(make([]byte, 1)); err != nil {
		t.Fatalf("Read: %v", err)
	}
	if rb.buf != nil {
		t.Fatal("buffer was not released after draining")
	}
}

func TestReadBioReadFromOnceError(t *testing.T) {
	rb := &ReadBio{}
	bio := rb.MakeCBIO()
	defer rb.Disconnect(bio)

	readErr := errors.New("read failure")
	n, err := rb.ReadFromOnce(&errReader{data: "ab", err: readErr})
	if n != 2 || !errors.Is(err, readErr) {
		t.Fatalf("ReadFromOnce = (%d, %v), want (2, %v)", n, err, readErr)
	}
	if len(rb.buf) != 2 || string(rb.buf) != "ab" {
		t.Fatalf("buffer after failed read = %q, want ab", rb.buf)
	}
}

func TestReadBioDisconnect(t *testing.T) {
	rb := &ReadBio{}
	bio := rb.MakeCBIO()

	other := &ReadBio{}
	other.Disconnect(bio)
	if loadReadPtr(bio) != rb {
		t.Fatal("Disconnect from another instance removed the mapping")
	}
	rb.Disconnect(bio)
	if loadReadPtr(bio) != nil {
		t.Fatal("mapping still present after Disconnect")
	}
	if got := readBioPending(bio); got != 0 {
		t.Fatalf("readBioPending after Disconnect = %d, want 0", got)
	}
}
