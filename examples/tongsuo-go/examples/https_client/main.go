// TLCP（国密 SSL）HTTPS 客户端案例。
//
// 握手由 tlcp.Dial 完成（内部走 NTLS），拿到的是 net.Conn，
// 之后手写一个 HTTP/1.1 请求并用 http.ReadResponse 解析即可。
package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"

	ts "github.com/elizabevil/tongsuo-go-sdk/v2"

	"tongsuo-go/internal/pki"
	"tongsuo-go/internal/tlcp"
)

func main() {
	certDir := flag.String("certs", "testdata", "证书目录")
	addr := flag.String("addr", "127.0.0.1:8443", "服务端地址")
	path := flag.String("path", "/", "请求路径")
	mode := flag.String("mode", "tlcp", "协议模式：tlcp 或 tls")
	flag.Parse()

	var conn *ts.Conn
	var err error
	switch *mode {
	case "tlcp":
		conn, err = tlcp.Dial(*addr, *certDir)
	case "tls":
		conn, err = dialTLS(*addr, *certDir)
	default:
		log.Fatalf("未知模式: %s（tlcp|tls）", *mode)
	}
	if err != nil {
		log.Fatalf("%s 连接失败: %v", *mode, err)
	}

	if v, err := conn.GetVersion(); err == nil {
		fmt.Fprintf(os.Stderr, "协商协议: %s\n", v)
	}
	if c, err := conn.CurrentCipher(); err == nil {
		fmt.Fprintf(os.Stderr, "协商套件: %s\n", c)
	}

	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", *path)
	if _, err := conn.Write([]byte(req)); err != nil {
		// The connection is discarded; its Close error is not actionable.
		_ = conn.Close()
		log.Fatalf("发送请求失败: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
	if err != nil {
		// The connection is discarded; its Close error is not actionable.
		_ = conn.Close()
		log.Fatalf("读取响应失败: %v", err)
	}

	body, err := io.ReadAll(resp.Body)
	// The body is fully read; its Close error does not affect the body contents.
	_ = resp.Body.Close()
	if err != nil {
		// The connection is discarded; its Close error is not actionable.
		_ = conn.Close()
		log.Fatalf("读取 body 失败: %v", err)
	}
	// The connection is discarded after reading the response.
	_ = conn.Close()

	fmt.Printf("%s\n", resp.Status)
	fmt.Printf("%s", body)
	if resp.StatusCode != http.StatusOK {
		os.Exit(2)
	}
}

// dialTLS 用普通 TLS 连接服务端，跳过证书校验（证书为自签，仅用于测试）。
func dialTLS(addr, certDir string) (*ts.Conn, error) {
	if _, err := pki.EnsurePlain(certDir); err != nil {
		return nil, err
	}
	ctx, err := ts.NewCtx()
	if err != nil {
		return nil, err
	}
	ctx.SetVerify(ts.VerifyNone, nil)
	return ts.Dial("tcp", addr, ctx, ts.InsecureSkipHostVerification, "localhost")
}
