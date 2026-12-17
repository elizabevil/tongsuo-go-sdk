package pki

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// PlainFiles 是普通（非国密）证书的路径集合。
type PlainFiles struct {
	Cert string
	Key  string
}

// PlainPaths 返回普通证书的约定路径。
func PlainPaths(certDir string) PlainFiles {
	intl := filepath.Join(certDir, "intl")
	return PlainFiles{
		Cert: filepath.Join(intl, "server.crt"),
		Key:  filepath.Join(intl, "server.key"),
	}
}

// EnsurePlain 生成一张普通的 RSA 自签证书，用于和国密双证书做对比。
func EnsurePlain(certDir string) (PlainFiles, error) {
	f := PlainPaths(certDir)
	if allExist(f.Cert, f.Key) {
		return f, nil
	}
	if err := os.MkdirAll(filepath.Dir(f.Cert), 0o755); err != nil {
		return f, err
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return f, err
	}

	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(100),
		Subject: pkix.Name{
			Country:      []string{"CN"},
			Organization: []string{"Plain TLS Test"},
			CommonName:   "localhost",
		},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(87600 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return f, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(f.Cert, certPEM, 0o644); err != nil {
		return f, err
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return f, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(f.Key, keyPEM, 0o600); err != nil {
		return f, err
	}

	return f, nil
}
