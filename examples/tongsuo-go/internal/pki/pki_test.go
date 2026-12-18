package pki

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPaths(t *testing.T) {
	dir := t.TempDir()
	files := Paths(dir)
	for name, path := range map[string]string{
		"CA":             files.CA,
		"ServerSignCert": files.ServerSignCert,
		"ServerSignKey":  files.ServerSignKey,
		"ServerEncCert":  files.ServerEncCert,
		"ServerEncKey":   files.ServerEncKey,
	} {
		if filepath.Dir(path) != filepath.Join(dir, "gm") {
			t.Fatalf("%s path = %s, want under gm/", name, path)
		}
		if name != "CA" && filepath.Base(path) == "" {
			t.Fatalf("%s path has no base name", name)
		}
	}
	plain := PlainPaths(dir)
	if filepath.Dir(plain.Cert) != filepath.Join(dir, "intl") {
		t.Fatalf("plain cert path = %s, want under intl/", plain.Cert)
	}
	if filepath.Dir(plain.Key) != filepath.Join(dir, "intl") {
		t.Fatalf("plain key path = %s, want under intl/", plain.Key)
	}
}

func TestEnsure(t *testing.T) {
	dir := t.TempDir()
	files, err := Ensure(dir)
	if err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	for _, path := range []string{files.CA, files.ServerSignCert, files.ServerSignKey, files.ServerEncCert, files.ServerEncKey} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("generated file %s: %v", path, err)
		}
	}
	if _, err := LoadCert(files.CA); err != nil {
		t.Fatalf("LoadCert(CA): %v", err)
	}
	if _, err := LoadKey(files.ServerSignKey); err != nil {
		t.Fatalf("LoadKey: %v", err)
	}
}

func TestEnsureReusesExistingFiles(t *testing.T) {
	dir := t.TempDir()
	files, err := Ensure(dir)
	if err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	before, err := os.ReadFile(files.CA)
	if err != nil {
		t.Fatalf("read CA: %v", err)
	}
	if _, err := Ensure(dir); err != nil {
		t.Fatalf("second Ensure: %v", err)
	}
	after, err := os.ReadFile(files.CA)
	if err != nil {
		t.Fatalf("read CA: %v", err)
	}
	if string(before) != string(after) {
		t.Fatal("Ensure regenerated the existing CA")
	}
}

func TestEnsureBadDir(t *testing.T) {
	dir := t.TempDir()
	notDir := filepath.Join(dir, "file")
	if err := os.WriteFile(notDir, []byte("x"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := Ensure(notDir); err == nil {
		t.Fatal("Ensure accepted a file as the certificate directory")
	}
	if _, err := EnsurePlain(notDir); err == nil {
		t.Fatal("EnsurePlain accepted a file as the certificate directory")
	}
}

func TestLoadCertAndKeyErrors(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.pem")
	if err := os.WriteFile(bad, []byte("not a key"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := LoadCert(bad); err == nil {
		t.Fatal("LoadCert accepted invalid PEM")
	}
	if _, err := LoadKey(bad); err == nil {
		t.Fatal("LoadKey accepted invalid PEM")
	}
	if _, err := LoadCert(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("LoadCert accepted a missing file")
	}
	if _, err := LoadKey(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("LoadKey accepted a missing file")
	}
}

func TestEnsurePlain(t *testing.T) {
	dir := t.TempDir()
	files, err := EnsurePlain(dir)
	if err != nil {
		t.Fatalf("EnsurePlain: %v", err)
	}
	for _, path := range []string{files.Cert, files.Key} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("generated file %s: %v", path, err)
		}
	}
	before, err := os.ReadFile(files.Cert)
	if err != nil {
		t.Fatalf("read cert: %v", err)
	}
	if _, err := EnsurePlain(dir); err != nil {
		t.Fatalf("second EnsurePlain: %v", err)
	}
	after, err := os.ReadFile(files.Cert)
	if err != nil {
		t.Fatalf("read cert: %v", err)
	}
	if string(before) != string(after) {
		t.Fatal("EnsurePlain regenerated the existing certificate")
	}
}
