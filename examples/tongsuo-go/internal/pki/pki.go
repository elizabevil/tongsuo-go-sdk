// Package pki 生成 TLCP 所需的 SM2 双证书（签名证书 + 加密证书）与 CA。
//
// TLCP（国密 SSL）与普通 TLS 的一个关键差异：服务端需要两张证书，
// 一张用于签名（sign），一张用于密钥交换（enc），且都必须是 SM2 密钥。
package pki

import (
	"math/big"
	"os"
	"path/filepath"
	"time"

	"github.com/elizabevil/tongsuo-go-sdk/v2/crypto"
)

// Files 是生成出来的证书/私钥路径集合。
type Files struct {
	CA             string
	ServerSignCert string
	ServerSignKey  string
	ServerEncCert  string
	ServerEncKey   string
}

// Paths 返回 certDir 下约定的文件路径（不检查是否存在）。
func Paths(certDir string) Files {
	gm := filepath.Join(certDir, "gm")
	return Files{
		CA:             filepath.Join(gm, "ca.crt"),
		ServerSignCert: filepath.Join(gm, "server_sign.crt"),
		ServerSignKey:  filepath.Join(gm, "server_sign.key"),
		ServerEncCert:  filepath.Join(gm, "server_enc.crt"),
		ServerEncKey:   filepath.Join(gm, "server_enc.key"),
	}
}

// Ensure 保证 certDir 下有一套可用的双证书；已存在则直接返回。
func Ensure(certDir string) (Files, error) {
	f := Paths(certDir)
	if allExist(f.CA, f.ServerSignCert, f.ServerSignKey, f.ServerEncCert, f.ServerEncKey) {
		return f, nil
	}
	if err := os.MkdirAll(filepath.Dir(f.CA), 0o755); err != nil {
		return f, err
	}

	caKey, err := crypto.GenerateECKey(crypto.SM2Curve)
	if err != nil {
		return f, err
	}
	ca, err := newCert(1, "TLCP Test CA", caKey, map[crypto.NID]string{
		crypto.NidBasicConstraints:       "critical,CA:TRUE",
		crypto.NidKeyUsage:               "critical,digitalSignature,keyCertSign,cRLSign",
		crypto.NidSubjectKeyIdentifier:   "hash",
		crypto.NidAuthorityKeyIdentifier: "keyid:always,issuer",
	})
	if err != nil {
		return f, err
	}
	if err := ca.Sign(caKey, crypto.DigestSM3); err != nil {
		return f, err
	}
	if err := saveCert(ca, f.CA); err != nil {
		return f, err
	}

	// 签名证书：只做签名
	if err := issue(ca, caKey, 2, f.ServerSignCert, f.ServerSignKey,
		"nonRepudiation, digitalSignature"); err != nil {
		return f, err
	}
	// 加密证书：只做密钥交换
	if err := issue(ca, caKey, 3, f.ServerEncCert, f.ServerEncKey,
		"keyAgreement, keyEncipherment, dataEncipherment"); err != nil {
		return f, err
	}
	return f, nil
}

// LoadCert 读取证书 PEM。
func LoadCert(path string) (*crypto.Certificate, error) {
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return crypto.LoadCertificateFromPEM(pem)
}

// LoadKey 读取 PEM 私钥。
func LoadKey(path string) (crypto.PrivateKey, error) {
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return crypto.LoadPrivateKeyFromPEM(pem)
}

func issue(ca *crypto.Certificate, caKey crypto.PrivateKey, serial int64,
	certPath, keyPath, keyUsage string,
) error {
	key, err := crypto.GenerateECKey(crypto.SM2Curve)
	if err != nil {
		return err
	}
	cert, err := newCert(serial, "localhost", key, map[crypto.NID]string{
		crypto.NidBasicConstraints: "critical,CA:FALSE",
		crypto.NidKeyUsage:         keyUsage,
	})
	if err != nil {
		return err
	}
	if err := cert.SetIssuer(ca); err != nil {
		return err
	}
	if err := cert.Sign(caKey, crypto.DigestSM3); err != nil {
		return err
	}
	if err := saveCert(cert, certPath); err != nil {
		return err
	}
	pem, err := key.MarshalPKCS8PrivateKeyPEM()
	if err != nil {
		return err
	}
	return os.WriteFile(keyPath, pem, 0o600)
}

func newCert(serial int64, cn string, key crypto.PrivateKey, ext map[crypto.NID]string) (*crypto.Certificate, error) {
	info := crypto.CertificateInfo{
		Serial:       big.NewInt(serial),
		Expires:      87600 * time.Hour, // 10 年
		Country:      "CN",
		Organization: "Tongsuo Test",
		CommonName:   cn,
	}
	cert, err := crypto.NewCertificate(&info, key)
	if err != nil {
		return nil, err
	}
	if err := cert.AddExtensions(ext); err != nil {
		return nil, err
	}
	return cert, nil
}

func saveCert(cert *crypto.Certificate, path string) error {
	pem, err := cert.MarshalPEM()
	if err != nil {
		return err
	}
	return os.WriteFile(path, pem, 0o644)
}

func allExist(paths ...string) bool {
	for _, p := range paths {
		if _, err := os.Stat(p); err != nil {
			return false
		}
	}
	return true
}
