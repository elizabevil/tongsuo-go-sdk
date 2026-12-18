// TLCP（国密 SSL）HTTPS 服务端案例。
//
// 与普通 HTTPS 的区别：
//  1. 上下文用 ts.NewCtxWithVersion(ts.NTLS)
//  2. 需要签名证书 + 加密证书两套（SM2）
//
// 之后就是标准库 http.Server —— ts.Listen 返回的是 net.Listener。
package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	ts "github.com/elizabevil/tongsuo-go-sdk/v2"
	"github.com/elizabevil/tongsuo-go-sdk/v2/crypto"

	"tongsuo-go/internal/pki"
	"tongsuo-go/internal/tlcp"
)

func main() {
	certDir := flag.String("certs", "testdata", "证书目录（不存在会自动生成）")
	addr := flag.String("addr", "127.0.0.1:8443", "监听地址")
	mode := flag.String("mode", "tlcp", "协议模式：tlcp（国密双证书）或 tls（普通 TLS）")
	flag.Parse()

	var lis net.Listener
	var err error
	switch *mode {
	case "tlcp":
		lis, err = tlcp.Listen(*addr, *certDir)
	case "tls":
		lis, err = listenTLS(*addr, *certDir)
	default:
		log.Fatalf("未知模式: %s（tlcp|tls）", *mode)
	}
	if err != nil {
		log.Fatalf("%s 监听失败: %v", *mode, err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		msg := "hello over TLCP"
		if *mode == "tls" {
			msg = "hello over TLS"
		}
		fmt.Fprintf(w, `{"msg":%q,"proto":%q,"path":%q}`+"\n", msg, r.Proto, r.URL.Path)
	})

	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	log.Printf("%s HTTPS 服务已启动: https://%s", *mode, lis.Addr())
	if err := srv.Serve(lis); err != nil && err != http.ErrServerClosed {
		log.Fatalf("服务退出: %v", err)
	}
}

// listenTLS 用普通（RSA）证书起标准 TLS 监听，用于和 TLCP 做交叉验证。
func listenTLS(addr, certDir string) (net.Listener, error) {
	files, err := pki.EnsurePlain(certDir)
	if err != nil {
		return nil, err
	}
	certPEM, err := os.ReadFile(files.Cert)
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(files.Key)
	if err != nil {
		return nil, err
	}
	cert, err := crypto.LoadCertificateFromPEM(certPEM)
	if err != nil {
		return nil, err
	}
	key, err := crypto.LoadPrivateKeyFromPEM(keyPEM)
	if err != nil {
		return nil, err
	}
	ctx, err := ts.NewCtx()
	if err != nil {
		return nil, err
	}
	if err := ctx.UseCertificate(cert); err != nil {
		return nil, err
	}
	if err := ctx.UsePrivateKey(key); err != nil {
		return nil, err
	}
	return ts.Listen("tcp", addr, ctx)
}
