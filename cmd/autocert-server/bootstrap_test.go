package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestServerTLSCertFollowsBaseDomain(t *testing.T) {
	dir := t.TempDir()
	crt, key := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	if err := ensureServerTLSCert(crt, key, "localhost"); err != nil {
		t.Fatal(err)
	}
	first, _ := os.ReadFile(crt)
	if err := ensureServerTLSCert(crt, key, "localhost"); err != nil {
		t.Fatal(err)
	}
	if same, _ := os.ReadFile(crt); !bytes.Equal(first, same) {
		t.Error("Zertifikat ohne Namensänderung neu erzeugt")
	}
	if err := ensureServerTLSCert(crt, key, "pki.example.ch"); err != nil {
		t.Fatal(err)
	}
	renewed, _ := os.ReadFile(crt)
	if bytes.Equal(first, renewed) || bootstrapCertNeedsRenewal(renewed, "pki.example.ch") {
		t.Error("Zertifikat nach Namensänderung nicht neu erzeugt")
	}
	// Unreadable files (e.g. a different format) are treated as provided by the operator.
	if bootstrapCertNeedsRenewal([]byte("kein PEM"), "other.example.ch") {
		t.Error("fremde Datei als erneuerungsbedürftig erkannt")
	}
}
