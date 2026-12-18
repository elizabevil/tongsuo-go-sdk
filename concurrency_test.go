package tongsuogo

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

func concurrentEchoServer(ln net.Listener, result chan<- error) {
	conn, err := ln.Accept()
	if err != nil {
		result <- err
		return
	}
	defer conn.Close()
	c, ok := conn.(*Conn)
	if !ok {
		result <- errors.New("accepted connection is not *Conn")
		return
	}
	if err := c.Handshake(); err != nil {
		result <- err
		return
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(c, buf); err != nil {
		result <- err
		return
	}
	if _, err := c.Write(buf); err != nil {
		result <- err
		return
	}
	result <- nil
}

func concurrentHelloClient(addr string, ctx *Ctx, result chan<- error) {
	c, err := Dial("tcp", addr, ctx, InsecureSkipHostVerification, "localhost")
	if err != nil {
		result <- err
		return
	}
	defer c.Close()
	if err := c.Handshake(); err != nil {
		result <- err
		return
	}
	if _, err := c.Write([]byte("hello")); err != nil {
		result <- err
		return
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(c, buf); err != nil {
		result <- err
		return
	}
	if string(buf) != "hello" {
		result <- fmt.Errorf("reply = %q", buf)
		return
	}
	result <- nil
}

func TestSharedCtxConcurrentConnections(t *testing.T) {
	key, cert := newTestKeyAndCert(t)
	serverCtx := newTestServerCtx(t, key, cert)
	clientCtx := newTestClientCtx(t)
	ln, err := Listen("tcp", "127.0.0.1:0", serverCtx)
	mustRootNoError(t, err)
	defer ln.Close()

	const clients = 8
	serverErr := make(chan error, clients)
	for range clients {
		go concurrentEchoServer(ln, serverErr)
	}
	var wg sync.WaitGroup
	clientErr := make(chan error, clients)
	for range clients {
		wg.Go(func() {
			concurrentHelloClient(ln.Addr().String(), clientCtx, clientErr)
		})
	}
	wg.Wait()
	close(clientErr)
	for err := range clientErr {
		if err != nil {
			t.Fatalf("client: %v", err)
		}
	}
	for range clients {
		if err := waitResult(t, serverErr, "server did not finish"); err != nil {
			t.Fatalf("server: %v", err)
		}
	}
}

func TestConnConcurrentReadWrite(t *testing.T) {
	key, cert := newTestKeyAndCert(t)
	client, server, rawClient, rawServer := newHandshakedConns(t,
		newTestClientCtx(t), newTestServerCtx(t, key, cert))
	defer rawClient.Close()
	defer rawServer.Close()
	defer server.Close()
	defer client.Close()
	mustRootNoError(t, client.SetDeadline(time.Now().Add(waitTimeout)))
	mustRootNoError(t, server.SetDeadline(time.Now().Add(waitTimeout)))

	payload := bytes.Repeat([]byte("abcdefgh"), 4096)
	serverErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 4096)
		total := 0
		for total < len(payload) {
			n, err := server.Read(buf)
			if err != nil {
				serverErr <- err
				return
			}
			total += n
			if _, err := server.Write(buf[:n]); err != nil {
				serverErr <- err
				return
			}
		}
		serverErr <- nil
	}()

	writeErr := runErr(func() error {
		_, err := client.Write(payload)
		return err
	})
	readErr := make(chan error, 1)
	go func() {
		got := make([]byte, 0, len(payload))
		buf := make([]byte, 4096)
		for len(got) < len(payload) {
			n, err := client.Read(buf)
			if err != nil {
				readErr <- err
				return
			}
			got = append(got, buf[:n]...)
		}
		if !bytes.Equal(got, payload) {
			readErr <- errors.New("echo payload mismatch")
			return
		}
		readErr <- nil
	}()

	if err := waitResult(t, writeErr, "Write did not return"); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := waitResult(t, readErr, "Read did not return"); err != nil {
		t.Fatalf("Read: %v", err)
	}
	if err := waitResult(t, serverErr, "server echo did not finish"); err != nil {
		t.Fatalf("server: %v", err)
	}
}

func TestConnConcurrentHandshakeAndClose(t *testing.T) {
	key, cert := newTestKeyAndCert(t)
	client, server, rawClient, rawServer := newHandshakedConns(t,
		newTestClientCtx(t), newTestServerCtx(t, key, cert))
	defer rawClient.Close()
	defer rawServer.Close()
	defer server.Close()

	handshakeErr := make(chan error, 2)
	for range 2 {
		go func() {
			handshakeErr <- client.Handshake()
		}()
	}
	for range 2 {
		if err := waitResult(t, handshakeErr, "concurrent Handshake timed out"); err != nil {
			t.Fatalf("concurrent Handshake: %v", err)
		}
	}

	closeErr := make(chan error, 4)
	for range 4 {
		go func() {
			closeErr <- client.Close()
		}()
	}
	for range 4 {
		if err := waitResult(t, closeErr, "concurrent Close timed out"); err != nil {
			t.Fatalf("concurrent Close: %v", err)
		}
	}
}

func sessionServerWorker(ln net.Listener, result chan<- error) {
	conn, err := ln.Accept()
	if err != nil {
		result <- err
		return
	}
	defer conn.Close()
	c, ok := conn.(*Conn)
	if !ok {
		result <- errors.New("accepted connection is not *Conn")
		return
	}
	if err := c.Handshake(); err != nil {
		result <- err
		return
	}
	buf := make([]byte, 1)
	if _, err := io.ReadFull(c, buf); err != nil {
		result <- err
		return
	}
	if _, err := c.Write(buf); err != nil {
		result <- err
		return
	}
	result <- nil
}

func sessionClientWorker(addr string, ctx *Ctx, sessions chan<- []byte, result chan<- error) {
	c, err := Dial("tcp", addr, ctx, InsecureSkipHostVerification, "localhost")
	if err != nil {
		result <- err
		return
	}
	defer c.Close()
	if err := c.Handshake(); err != nil {
		result <- err
		return
	}
	session, err := c.GetSession()
	if err != nil {
		result <- err
		return
	}
	sessions <- session
	if _, err := c.Write([]byte("x")); err != nil {
		result <- err
		return
	}
	buf := make([]byte, 1)
	if _, err := io.ReadFull(c, buf); err != nil {
		result <- err
		return
	}
	result <- nil
}

func TestConcurrentSessionExport(t *testing.T) {
	key, cert := newTestKeyAndCert(t)
	serverCtx := newTestServerCtx(t, key, cert)
	clientCtx, err := NewCtxWithVersion(TLSv1_2)
	mustRootNoError(t, err)
	clientCtx.SetVerify(VerifyNone, nil)
	ln, err := Listen("tcp", "127.0.0.1:0", serverCtx)
	mustRootNoError(t, err)
	defer ln.Close()

	const clients = 4
	serverErr := make(chan error, clients)
	for range clients {
		go sessionServerWorker(ln, serverErr)
	}
	var wg sync.WaitGroup
	clientErr := make(chan error, clients)
	sessions := make(chan []byte, clients)
	for range clients {
		wg.Go(func() {
			sessionClientWorker(ln.Addr().String(), clientCtx, sessions, clientErr)
		})
	}
	wg.Wait()
	close(clientErr)
	close(sessions)
	for err := range clientErr {
		if err != nil {
			t.Fatalf("client: %v", err)
		}
	}
	for range clients {
		if session := waitResult(t, sessions, "session export timed out"); len(session) == 0 {
			t.Fatal("GetSession returned an empty session")
		}
		if err := waitResult(t, serverErr, "server did not finish"); err != nil {
			t.Fatalf("server: %v", err)
		}
	}
}
