package tongsuogo

import (
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
)

func benchmarkHandshake(b *testing.B, clientCtx, serverCtx *Ctx) {
	b.Helper()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		rawClient, rawServer := newTestTCPConns(b)
		server, err := Server(rawServer, serverCtx)
		if err != nil {
			b.Fatalf("Server: %v", err)
		}
		client, err := Client(rawClient, clientCtx)
		if err != nil {
			b.Fatalf("Client: %v", err)
		}
		serverHS := runErr(server.Handshake)
		clientHS := runErr(client.Handshake)
		if err := waitResult(b, serverHS, "server handshake timed out"); err != nil {
			b.Fatalf("server handshake: %v", err)
		}
		if err := waitResult(b, clientHS, "client handshake timed out"); err != nil {
			b.Fatalf("client handshake: %v", err)
		}
		client.Close()
		server.Close()
	}
}

func BenchmarkTLSHandshake(b *testing.B) {
	key, cert := newTestKeyAndCert(b)
	benchmarkHandshake(b, newTestClientCtx(b), newTestServerCtx(b, key, cert))
}

func BenchmarkTLS12Handshake(b *testing.B) {
	key, cert := newTestKeyAndCert(b)
	clientCtx, err := NewCtxWithVersion(TLSv1_2)
	if err != nil {
		b.Fatalf("NewCtxWithVersion: %v", err)
	}
	clientCtx.SetVerify(VerifyNone, nil)
	serverCtx, err := NewCtxWithVersion(TLSv1_2)
	if err != nil {
		b.Fatalf("NewCtxWithVersion: %v", err)
	}
	if err := serverCtx.UsePrivateKey(key); err != nil {
		b.Fatalf("UsePrivateKey: %v", err)
	}
	if err := serverCtx.UseCertificate(cert); err != nil {
		b.Fatalf("UseCertificate: %v", err)
	}
	benchmarkHandshake(b, clientCtx, serverCtx)
}

func BenchmarkConnWrite(b *testing.B) {
	for _, size := range []int{1024, 64 * 1024} {
		b.Run(fmt.Sprintf("size=%d", size), func(b *testing.B) {
			key, cert := newTestKeyAndCert(b)
			client, server, rawClient, rawServer := newHandshakedConns(b,
				newTestClientCtx(b), newTestServerCtx(b, key, cert))
			defer rawClient.Close()
			defer rawServer.Close()

			drainErr := make(chan error, 1)
			go func() {
				_, err := io.Copy(io.Discard, server)
				drainErr <- err
			}()

			buf := make([]byte, size)
			b.SetBytes(int64(size))
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				if _, err := client.Write(buf); err != nil {
					b.Fatalf("Write: %v", err)
				}
			}
			b.StopTimer()
			client.Close()
			server.Close()
			<-drainErr
		})
	}
}

func BenchmarkConnRead(b *testing.B) {
	for _, size := range []int{1024, 64 * 1024} {
		b.Run(fmt.Sprintf("size=%d", size), func(b *testing.B) {
			key, cert := newTestKeyAndCert(b)
			client, server, rawClient, rawServer := newHandshakedConns(b,
				newTestClientCtx(b), newTestServerCtx(b, key, cert))
			defer rawClient.Close()
			defer rawServer.Close()

			writeErr := make(chan error, 1)
			go func() {
				payload := make([]byte, 64*1024)
				for {
					if _, err := server.Write(payload); err != nil {
						writeErr <- err
						return
					}
				}
			}()

			buf := make([]byte, size)
			b.SetBytes(int64(size))
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				if _, err := client.Read(buf); err != nil {
					b.Fatalf("Read: %v", err)
				}
			}
			b.StopTimer()
			client.Close()
			server.Close()
			<-writeErr
		})
	}
}

func BenchmarkSessionExport(b *testing.B) {
	key, cert := newTestKeyAndCert(b)
	clientCtx, err := NewCtxWithVersion(TLSv1_2)
	if err != nil {
		b.Fatalf("NewCtxWithVersion: %v", err)
	}
	clientCtx.SetVerify(VerifyNone, nil)
	client, server, rawClient, rawServer := newHandshakedConns(b,
		clientCtx, newTestServerCtx(b, key, cert))
	defer rawClient.Close()
	defer rawServer.Close()
	defer client.Close()
	defer server.Close()

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := client.GetSession(); err != nil {
			b.Fatalf("GetSession: %v", err)
		}
	}
}

func startAcceptingHandshakes(ln net.Listener, clients int) <-chan error {
	serverErr := make(chan error, clients)
	for range clients {
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				serverErr <- err
				return
			}
			defer conn.Close()
			c, ok := conn.(*Conn)
			if !ok {
				serverErr <- errors.New("accepted connection is not *Conn")
				return
			}
			serverErr <- c.Handshake()
		}()
	}
	return serverErr
}

func dialAndHandshake(addr string, ctx *Ctx) error {
	c, err := Dial("tcp", addr, ctx, InsecureSkipHostVerification, "localhost")
	if err != nil {
		return err
	}
	defer c.Close()
	return c.Handshake()
}

func BenchmarkConcurrentHandshakes(b *testing.B) {
	key, cert := newTestKeyAndCert(b)
	serverCtx := newTestServerCtx(b, key, cert)
	clientCtx := newTestClientCtx(b)

	for _, clients := range []int{1, 4, 16} {
		b.Run(fmt.Sprintf("clients=%d", clients), func(b *testing.B) {
			ln, err := Listen("tcp", "127.0.0.1:0", serverCtx)
			if err != nil {
				b.Fatalf("Listen: %v", err)
			}
			defer ln.Close()
			addr := ln.Addr().String()
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				serverErr := startAcceptingHandshakes(ln, clients)

				var wg sync.WaitGroup
				clientErr := make(chan error, clients)
				for range clients {
					wg.Go(func() {
						clientErr <- dialAndHandshake(addr, clientCtx)
					})
				}
				wg.Wait()
				close(clientErr)
				for err := range clientErr {
					if err != nil {
						b.Fatalf("client handshake: %v", err)
					}
				}
				for range clients {
					if err := <-serverErr; err != nil {
						b.Fatalf("server handshake: %v", err)
					}
				}
			}
		})
	}
}
