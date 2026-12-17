package main

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"tongsuo-go/internal/tlcp"
)

// TestTLCPHTTPS 用 TLCP 客户端对本进程启动的 TLCP 服务端完成一次真实 GET。
// 这是「SDK 可用」最直接的证据：握手 + HTTP 语义都走通。
func TestTLCPHTTPS(t *testing.T) {
	dir := t.TempDir()

	lis, err := tlcp.Listen("127.0.0.1:0", dir)
	if err != nil {
		t.Fatalf("启动 TLCP listener 失败: %v", err)
	}
	defer lis.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "hello over TLCP (proto=%s)", r.Proto)
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	// Serve returns after srv.Close; its error is not part of this test.
	go func() { _ = srv.Serve(lis) }()
	defer srv.Close()

	conn, err := tlcp.Dial(lis.Addr().String(), dir)
	if err != nil {
		t.Fatalf("TLCP 握手失败: %v", err)
	}
	defer conn.Close()

	if v, err := conn.GetVersion(); err == nil {
		t.Logf("协商协议: %s", v)
	}
	if c, err := conn.CurrentCipher(); err == nil {
		t.Logf("协商套件: %s", c)
	}

	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")); err != nil {
		t.Fatalf("写请求失败: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("读响应失败: %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("读 body 失败: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("状态码 = %d，期望 200", resp.StatusCode)
	}
	if !strings.Contains(string(body), "hello over TLCP") {
		t.Fatalf("响应体不符合预期: %q", body)
	}
}
