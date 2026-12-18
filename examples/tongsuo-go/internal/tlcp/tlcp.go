// Package tlcp 封装「生成/加载双证书 + 配 NTLS 上下文」的样板代码，
// 供 https_server、https_client、compare 复用。
package tlcp

import (
	"net"

	ts "github.com/elizabevil/tongsuo-go-sdk/v2"

	"tongsuo-go/internal/pki"
)

// Listen 准备服务端双证书并返回已完成 NTLS 配置的 listener。
func Listen(addr, certDir string) (net.Listener, error) {
	files, err := pki.Ensure(certDir)
	if err != nil {
		return nil, err
	}

	ctx, err := ts.NewCtxWithVersion(ts.NTLS)
	if err != nil {
		return nil, err
	}

	signCert, err := pki.LoadCert(files.ServerSignCert)
	if err != nil {
		return nil, err
	}
	signKey, err := pki.LoadKey(files.ServerSignKey)
	if err != nil {
		return nil, err
	}
	encCert, err := pki.LoadCert(files.ServerEncCert)
	if err != nil {
		return nil, err
	}
	encKey, err := pki.LoadKey(files.ServerEncKey)
	if err != nil {
		return nil, err
	}

	if err := ctx.UseSignCertificate(signCert); err != nil {
		return nil, err
	}
	if err := ctx.UseSignPrivateKey(signKey); err != nil {
		return nil, err
	}
	if err := ctx.UseEncryptCertificate(encCert); err != nil {
		return nil, err
	}
	if err := ctx.UseEncryptPrivateKey(encKey); err != nil {
		return nil, err
	}

	return ts.Listen("tcp", addr, ctx)
}

// Dial 建立 TLCP 连接：用自签 CA 校验服务端，跳过主机名（证书 CN=localhost）。
func Dial(addr, certDir string) (*ts.Conn, error) {
	files, err := pki.Ensure(certDir)
	if err != nil {
		return nil, err
	}
	ctx, err := ts.NewCtxWithVersion(ts.NTLS)
	if err != nil {
		return nil, err
	}
	if err := ctx.LoadVerifyLocations(files.CA, ""); err != nil {
		return nil, err
	}
	return ts.Dial("tcp", addr, ctx, ts.InsecureSkipHostVerification, "localhost")
}
