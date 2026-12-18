package tlcp

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestListenAndDialHandshake(t *testing.T) {
	dir := t.TempDir()
	ln, err := Listen("127.0.0.1:0", dir)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	serverErr := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()
		handshake, ok := conn.(interface{ Handshake() error })
		if !ok {
			serverErr <- errors.New("accepted connection does not support Handshake")
			return
		}
		if err := handshake.Handshake(); err != nil {
			serverErr <- fmt.Errorf("server handshake: %w", err)
			return
		}
		payload := make([]byte, 5)
		if _, err := io.ReadFull(conn, payload); err != nil {
			serverErr <- fmt.Errorf("server read: %w", err)
			return
		}
		if string(payload) != "hello" {
			serverErr <- fmt.Errorf("server payload = %q", payload)
			return
		}
		if _, err := conn.Write([]byte("world")); err != nil {
			serverErr <- fmt.Errorf("server write: %w", err)
			return
		}
		serverErr <- nil
	}()

	client, err := Dial(ln.Addr().String(), dir)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer client.Close()
	if err := client.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if _, err := client.Write([]byte("hello")); err != nil {
		t.Fatalf("client write: %v", err)
	}
	reply := make([]byte, 5)
	if _, err := io.ReadFull(client, reply); err != nil {
		t.Fatalf("client read: %v", err)
	}
	if string(reply) != "world" {
		t.Fatalf("client reply = %q, want world", reply)
	}
	select {
	case err := <-serverErr:
		if err != nil {
			t.Fatalf("server: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for the server")
	}
}

func TestListenErrors(t *testing.T) {
	dir := t.TempDir()
	notDir := filepath.Join(dir, "file")
	if err := os.WriteFile(notDir, []byte("x"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := Listen("127.0.0.1:0", notDir); err == nil {
		t.Fatal("Listen accepted a file as the certificate directory")
	}
	if _, err := Listen("bad network", dir); err == nil {
		t.Fatal("Listen accepted an invalid network")
	}
}

func TestDialErrors(t *testing.T) {
	dir := t.TempDir()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("close listener: %v", err)
	}
	if _, err := Dial(addr, dir); err == nil {
		t.Fatal("Dial succeeded on a closed port")
	}

	notDir := filepath.Join(dir, "file")
	if err := os.WriteFile(notDir, []byte("x"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := Dial(addr, notDir); err == nil {
		t.Fatal("Dial accepted a file as the certificate directory")
	}
}
