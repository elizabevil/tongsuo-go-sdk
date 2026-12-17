// 证书生成入口：一次产出两组材料
//
//	国密双证书：ca.crt + server_sign.{crt,key} + server_enc.{crt,key}（SM2）
//	普通证书  ：plain_server.{crt,key}（RSA，用于对比）
//
// 由 `just certs` 调用，证书目录默认 sdk/tongsuo-go/testdata/certs。
package main

import (
	"flag"
	"fmt"
	"log"
	"os"

	"tongsuo-go/internal/pki"
)

func main() {
	out := flag.String("out", "testdata", "证书输出目录")
	flag.Parse()

	gm, err := pki.Ensure(*out)
	if err != nil {
		log.Fatalf("生成国密双证书失败: %v", err)
	}
	plain, err := pki.EnsurePlain(*out)
	if err != nil {
		log.Fatalf("生成普通证书失败: %v", err)
	}

	fmt.Printf("目录: %s\n\n", *out)
	fmt.Println("国密双证书（SM2）:")
	for _, f := range []string{gm.CA, gm.ServerSignCert, gm.ServerSignKey, gm.ServerEncCert, gm.ServerEncKey} {
		fmt.Printf("  %s\n", f)
	}
	fmt.Println("\n普通证书（RSA，对照组）:")
	for _, f := range []string{plain.Cert, plain.Key} {
		fmt.Printf("  %s\n", f)
	}

	if _, err := os.Stat(gm.CA); err != nil {
		log.Fatalf("校验失败: %v", err)
	}
}
