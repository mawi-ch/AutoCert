package api

import (
	"testing"

	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/store"
)

// Die Liste braucht "renewable", obwohl der Schlüssel entfernt wird – die Berechnung muss vor dem Scrubben laufen.
func TestScrubCertKeepsRenewable(t *testing.T) {
	in := &store.Certificate{SourceType: "internal_ca", IssuingCAID: "ca1", PrivateKeySealed: &acrypto.SealedBlob{}}
	out := scrubCert(in)
	if out.PrivateKeySealed != nil || !out.Renewable {
		t.Fatalf("scrubCert: key=%v renewable=%v", out.PrivateKeySealed, out.Renewable)
	}
	if in.Renewable || in.PrivateKeySealed == nil {
		t.Fatal("scrubCert darf das Original nicht ändern")
	}
}
