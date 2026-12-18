package crypto

import (
	"bytes"
	"errors"
	"math/big"
	"net"
	"path/filepath"
	"testing"
	"time"
)

func requireTestNoError(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestNameAPI(t *testing.T) {
	name, err := NewName()
	requireTestNoError(t, err)

	requireTestNoError(t, name.AddTextEntry("C", "US"))
	requireTestNoError(t, name.AddTextEntries(map[string]string{
		"O":  "Test Org",
		"CN": "api.example.com",
	}))
	if got, ok := name.GetEntry(NidCountryName); !ok || got != "US" {
		t.Fatalf("country = (%q, %v), want (US, true)", got, ok)
	}
	if got, ok := name.GetEntry(NidOrganizationName); !ok || got != "Test Org" {
		t.Fatalf("organization = (%q, %v), want (Test Org, true)", got, ok)
	}
	if got, ok := name.GetEntry(NidCommonName); !ok || got != "api.example.com" {
		t.Fatalf("common name = (%q, %v), want (api.example.com, true)", got, ok)
	}
	if got, ok := name.GetEntry(NidLocalityName); ok || got != "" {
		t.Fatalf("locality = (%q, %v), want (\"\", false)", got, ok)
	}
}

func TestCertAccessors(t *testing.T) {
	key, cert := newErrorTestKeyAndCert(t)

	subject, err := cert.GetSubjectName()
	requireTestNoError(t, err)
	if got, ok := subject.GetEntry(NidCommonName); !ok || got != "localhost" {
		t.Fatalf("subject common name = (%q, %v), want (localhost, true)", got, ok)
	}
	issuer, err := cert.GetIssuerName()
	requireTestNoError(t, err)
	if got, ok := issuer.GetEntry(NidCommonName); !ok || got != "localhost" {
		t.Fatalf("issuer common name = (%q, %v), want (localhost, true)", got, ok)
	}

	serial, ok := new(big.Int).SetString(cert.GetSerialNumberHex(), 16)
	if !ok || serial.Cmp(big.NewInt(1)) != 0 {
		t.Fatalf("serial = %q, want 1", cert.GetSerialNumberHex())
	}
	if got := cert.GetVersion(); got != X509V3 {
		t.Fatalf("version = %v, want %v", got, X509V3)
	}
	if cert.GetCert() == nil {
		t.Fatal("GetCert returned nil")
	}

	pub, err := cert.PublicKey()
	requireTestNoError(t, err)
	if pub.KeyType() != key.KeyType() {
		t.Fatalf("public key type = %v, want %v", pub.KeyType(), key.KeyType())
	}
	pemBlock, err := cert.MarshalPEM()
	requireTestNoError(t, err)
	loaded, err := LoadCertificateFromPEM(pemBlock)
	requireTestNoError(t, err)
	loadedName, err := loaded.GetSubjectName()
	requireTestNoError(t, err)
	if got, ok := loadedName.GetEntry(NidCommonName); !ok || got != "localhost" {
		t.Fatalf("loaded common name = (%q, %v), want (localhost, true)", got, ok)
	}
	loadedSerial, ok := new(big.Int).SetString(loaded.GetSerialNumberHex(), 16)
	if !ok || loadedSerial.Cmp(big.NewInt(1)) != 0 {
		t.Fatalf("loaded serial = %q, want 1", loaded.GetSerialNumberHex())
	}
}

func TestCertMutators(t *testing.T) {
	key, err := GenerateECKey(Prime256v1)
	requireTestNoError(t, err)
	cert, err := NewCertificate(&CertificateInfo{
		Serial:       big.NewInt(1),
		Expires:      time.Hour,
		Country:      "CN",
		Organization: "Test",
		CommonName:   "localhost",
	}, key)
	requireTestNoError(t, err)

	requireTestNoError(t, cert.SetVersion(X509V3))
	if got := cert.GetVersion(); got != X509V3 {
		t.Fatalf("version = %v, want %v", got, X509V3)
	}
	requireTestNoError(t, cert.SetIssueDate(0))
	requireTestNoError(t, cert.SetExpireDate(2*time.Hour))
	requireTestNoError(t, cert.SetSerial(big.NewInt(42)))
	serial, ok := new(big.Int).SetString(cert.GetSerialNumberHex(), 16)
	if !ok || serial.Cmp(big.NewInt(42)) != 0 {
		t.Fatalf("serial = %q, want 42", cert.GetSerialNumberHex())
	}

	name, err := NewName()
	requireTestNoError(t, err)
	requireTestNoError(t, name.AddTextEntry("CN", "mutated.example"))
	requireTestNoError(t, cert.SetSubjectName(name))
	requireTestNoError(t, cert.SetIssuerName(name))
	subject, err := cert.GetSubjectName()
	requireTestNoError(t, err)
	if got, ok := subject.GetEntry(NidCommonName); !ok || got != "mutated.example" {
		t.Fatalf("subject common name = (%q, %v), want (mutated.example, true)", got, ok)
	}

	caKey, caCert := newErrorTestKeyAndCert(t)
	requireTestNoError(t, cert.SetIssuer(caCert))
	if cert.Issuer != caCert {
		t.Fatal("SetIssuer did not store the issuer certificate")
	}
	issuer, err := cert.GetIssuerName()
	requireTestNoError(t, err)
	if got, ok := issuer.GetEntry(NidCommonName); !ok || got != "localhost" {
		t.Fatalf("issuer common name = (%q, %v), want (localhost, true)", got, ok)
	}
	requireTestNoError(t, cert.SetPubKey(caKey.Public()))
}

func TestCertExtensionsAndChecks(t *testing.T) {
	key, err := GenerateECKey(Prime256v1)
	requireTestNoError(t, err)
	cert, err := NewCertificate(&CertificateInfo{
		Serial:       big.NewInt(1),
		Expires:      time.Hour,
		Country:      "CN",
		Organization: "Test",
		CommonName:   "localhost",
	}, key)
	requireTestNoError(t, err)
	requireTestNoError(t, cert.AddExtensions(map[NID]string{
		NidSubjectAltName:       "DNS:localhost,DNS:*.example.com,IP:127.0.0.1,IP:::1,email:test@example.com",
		NidBasicConstraints:     "CA:FALSE",
		NidSubjectKeyIdentifier: "hash",
	}))
	requireTestNoError(t, cert.Sign(key, DigestSHA256))

	requireTestNoError(t, cert.CheckHost("localhost", 0))
	requireTestNoError(t, cert.CheckHost("a.example.com", 0))
	requireTestNoError(t, cert.VerifyHostname("localhost"))
	requireTestNoError(t, cert.CheckIP(net.ParseIP("127.0.0.1"), 0))
	requireTestNoError(t, cert.CheckIP(net.ParseIP("::1"), 0))
	requireTestNoError(t, cert.VerifyHostname("127.0.0.1"))
	requireTestNoError(t, cert.VerifyHostname("[::1]"))
	requireTestNoError(t, cert.CheckEmail("test@example.com", 0))

	failures := []error{
		cert.CheckHost("wrong.example", 0),
		cert.CheckHost("example.com", NoWildcards),
		cert.CheckIP(net.ParseIP("192.0.2.1"), 0),
		cert.CheckEmail("other@example.com", 0),
		cert.VerifyHostname("wrong.example"),
	}
	for _, err := range failures {
		if !errors.Is(err, ErrMatchFailed) {
			t.Fatalf("mismatch error = %v, want %v", err, ErrMatchFailed)
		}
	}
}

func TestCertErrorCases(t *testing.T) {
	if _, err := LoadCertificateFromPEM(nil); !errors.Is(err, ErrNoCert) {
		t.Fatalf("LoadCertificateFromPEM(nil) = %v, want %v", err, ErrNoCert)
	}
	if err := validateExtensionInput(0, "x"); !errors.Is(err, ErrInvalidNid) {
		t.Fatalf("validateExtensionInput(0) = %v, want %v", err, ErrInvalidNid)
	}
	if err := validateExtensionInput(NidBasicConstraints, ""); !errors.Is(err, ErrEmptyExtensionValue) {
		t.Fatalf("validateExtensionInput(empty) = %v, want %v", err, ErrEmptyExtensionValue)
	}

	var empty Certificate
	if err := empty.AddExtension(NidBasicConstraints, "CA:TRUE"); err == nil {
		t.Fatal("AddExtension on a nil certificate succeeded")
	}

	key, err := GenerateECKey(Prime256v1)
	requireTestNoError(t, err)
	cert, err := NewCertificate(&CertificateInfo{
		Serial:       big.NewInt(1),
		Expires:      time.Hour,
		Country:      "CN",
		Organization: "Test",
		CommonName:   "localhost",
	}, key)
	requireTestNoError(t, err)
	if err := cert.Sign(key, DigestAlgo(0xffff)); !errors.Is(err, ErrUnsupportedDigest) {
		t.Fatalf("Sign(unsupported digest) = %v, want %v", err, ErrUnsupportedDigest)
	}
	if err := cert.AddExtensions(map[NID]string{NidBasicConstraints: ""}); err == nil {
		t.Fatal("AddExtensions accepted an empty value")
	}

	ref := struct{}{}
	wrapped := NewCertWrapper(nil, &ref)
	if wrapped == nil || wrapped.x != nil || wrapped.ref != &ref {
		t.Fatal("NewCertWrapper did not keep the reference")
	}
	if bare := NewCertWrapper(nil); bare == nil || bare.x != nil || bare.ref != nil {
		t.Fatal("NewCertWrapper without a reference returned an unexpected value")
	}
}

func TestPEMFileRoundTrip(t *testing.T) {
	_, cert := newErrorTestKeyAndCert(t)
	pemBlock, err := cert.MarshalPEM()
	requireTestNoError(t, err)

	path := filepath.Join(t.TempDir(), "cert.pem")
	requireTestNoError(t, SavePEMToFile(pemBlock, path))
	loaded, err := LoadPEMFromFile(path)
	requireTestNoError(t, err)
	if !bytes.Equal(loaded, pemBlock) {
		t.Fatal("loaded PEM differs from the saved PEM")
	}
	if err := SavePEMToFile(pemBlock, t.TempDir()); err == nil {
		t.Fatal("SavePEMToFile to a directory succeeded")
	}
}
