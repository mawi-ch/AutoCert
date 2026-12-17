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
		t.Error("certificate regenerated without a name change")
	}
	if err := ensureServerTLSCert(crt, key, "pki.example.ch"); err != nil {
		t.Fatal(err)
	}
	renewed, _ := os.ReadFile(crt)
	if bytes.Equal(first, renewed) || bootstrapCertNeedsRenewal(renewed, "pki.example.ch") {
		t.Error("certificate not regenerated after a name change")
	}
	// Unreadable files (e.g. a different format) are treated as provided by the operator.
	if bootstrapCertNeedsRenewal([]byte("no PEM"), "other.example.ch") {
		t.Error("foreign file detected as due for renewal")
	}
}
