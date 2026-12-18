package crypto

import (
	"encoding/pem"
	"os"
	"testing"
)

func addPEMSeeds(f *testing.F) {
	f.Add([]byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"))
	f.Add([]byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"))
	for _, path := range []string{
		"../test/certs/sm2.key",
		"../test/certs/sm2-cert.pem",
		"../test/certs/sm2/server_enc.crt",
		"../test/certs/sm2/server_sign.key",
	} {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		f.Add(data)
		if block, _ := pem.Decode(data); block != nil {
			f.Add(block.Bytes)
		}
	}
}

func FuzzLoadPrivateKeyFromPEM(f *testing.F) {
	addPEMSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		key, err := LoadPrivateKeyFromPEM(data)
		if err != nil || key == nil {
			return
		}
		if _, err := key.MarshalPKIXPublicKeyPEM(); err != nil {
			t.Logf("MarshalPKIXPublicKeyPEM: %v", err)
		}
	})
}

func FuzzLoadPrivateKeyFromDER(f *testing.F) {
	addPEMSeeds(f)
	f.Fuzz(func(_ *testing.T, data []byte) {
		if _, err := LoadPrivateKeyFromDER(data); err != nil {
			return
		}
	})
}

func FuzzLoadPublicKeyFromPEM(f *testing.F) {
	addPEMSeeds(f)
	f.Fuzz(func(_ *testing.T, data []byte) {
		if _, err := LoadPublicKeyFromPEM(data); err != nil {
			return
		}
	})
}

func FuzzLoadPublicKeyFromDER(f *testing.F) {
	addPEMSeeds(f)
	f.Fuzz(func(_ *testing.T, data []byte) {
		if _, err := LoadPublicKeyFromDER(data); err != nil {
			return
		}
	})
}

func FuzzLoadCertificateFromPEM(f *testing.F) {
	addPEMSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		cert, err := LoadCertificateFromPEM(data)
		if err != nil || cert == nil {
			return
		}
		if _, err := cert.MarshalPEM(); err != nil {
			t.Logf("MarshalPEM: %v", err)
		}
	})
}

func FuzzLoadDHParametersFromPEM(f *testing.F) {
	addPEMSeeds(f)
	f.Fuzz(func(_ *testing.T, data []byte) {
		if _, err := LoadDHParametersFromPEM(data); err != nil {
			return
		}
	})
}
