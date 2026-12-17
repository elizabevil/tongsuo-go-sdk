// 对比案例：普通证书 HTTPS（TLS）与国密双证书 HTTPS（TLCP）。
//
// 目的不是证明 TLS 不能用，而是把差异摆出来：
//   - 协议版本：TLS1.3 vs NTLSv1.1
//   - 密码套件：AES-GCM 系列 vs ECC-SM2-SM4-GCM-SM3
//   - 证书：单证书 vs 签名/加密双证书
package main

import (
	"bufio"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"time"

	"tongsuo-go/internal/pki"
	"tongsuo-go/internal/tlcp"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	certDir := flag.String("certs", "testdata", "证书目录")
	flag.Parse()

	plain, err := pki.EnsurePlain(*certDir)
	if err != nil {
		return fmt.Errorf("准备普通证书失败: %w", err)
	}
	if _, err := pki.Ensure(*certDir); err != nil {
		return fmt.Errorf("准备国密双证书失败: %w", err)
	}

	// 普通证书 HTTPS：Go 标准库 crypto/tls
	pair, err := tls.LoadX509KeyPair(plain.Cert, plain.Key)
	if err != nil {
		return fmt.Errorf("加载普通证书失败: %w", err)
	}
	tlsLis, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{pair}})
	if err != nil {
		return fmt.Errorf("普通 TLS 监听失败: %w", err)
	}
	// The listener is closed when the comparison ends; its Close error is not actionable.
	defer func() { _ = tlsLis.Close() }()
	// Requests go over the loopback listener; Serve errors are not part of the demo output.
	go func() { _ = (&http.Server{Handler: handler(), ReadHeaderTimeout: 5 * time.Second}).Serve(tlsLis) }()

	// 国密双证书 HTTPS：SDK（NTLS）
	tlcpLis, err := tlcp.Listen("127.0.0.1:0", *certDir)
	if err != nil {
		return fmt.Errorf("TLCP 监听失败: %w", err)
	}
	// The listener is closed when the comparison ends; its Close error is not actionable.
	defer func() { _ = tlcpLis.Close() }()
	// Requests go over the loopback listener; Serve errors are not part of the demo output.
	go func() { _ = (&http.Server{Handler: handler(), ReadHeaderTimeout: 5 * time.Second}).Serve(tlcpLis) }()

	fmt.Printf("%-18s %-12s %-30s %s\n", "场景", "协议", "套件", "GET /")
	fmt.Println("--------------------------------------------------------------------------------")

	tconn, err := tls.Dial("tcp", tlsLis.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		return fmt.Errorf("普通 TLS 握手失败: %w", err)
	}
	st := tconn.ConnectionState()
	fmt.Printf("%-18s %-12s %-30s %s\n",
		"普通证书(TLS)", tls.VersionName(st.Version), tls.CipherSuiteName(st.CipherSuite), getOver(tconn))
	// The connection is discarded after reading the response.
	_ = tconn.Close()

	gconn, err := tlcp.Dial(tlcpLis.Addr().String(), *certDir)
	if err != nil {
		return fmt.Errorf("TLCP 握手失败: %w", err)
	}
	ver, _ := gconn.GetVersion()
	cipher, _ := gconn.CurrentCipher()
	fmt.Printf("%-18s %-12s %-30s %s\n", "国密双证书(TLCP)", ver, cipher, getOver(gconn))
	// The connection is discarded after reading the response.
	_ = gconn.Close()
	return nil
}

func handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "ok from %s", r.Proto)
	})
	return mux
}

func getOver(conn io.ReadWriter) string {
	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")); err != nil {
		return "写失败"
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
	if err != nil {
		return "读失败"
	}
	// The body is fully read by the caller; a Close error does not affect the response text.
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return fmt.Sprintf("%s (%q)", resp.Status, string(b))
}
