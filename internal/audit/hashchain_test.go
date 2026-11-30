package audit

import "testing"

func TestAuditHashChainTamperDetection(t *testing.T) {
	log := NewLogger("", "cef")
	log.Record("tenant-1", "marco", "10.0.0.5", "ca.create", "ca", "subca-1", map[string]string{"cn": "Intern Issuing CA"})
	log.Record("tenant-1", "marco", "10.0.0.5", "cert.issue", "cert", "cert-99", map[string]string{"fqdn": "nas01.intern.lan"})
	log.Record("tenant-2", "system", "127.0.0.1", "cert.renew", "cert", "cert-42", map[string]string{"fqdn": "*.kunde.ch"})

	chain := log.All()
	ok, count, err := VerifyChain(chain)
	if !ok || count != 3 || err != nil {
		t.Fatalf("intakte Kette als fehlerhaft gemeldet: ok=%v count=%d err=%v", ok, count, err)
	}

	// Manipulation eines Eintrags in der Mitte simulieren
	chain[1].Actor = "attacker"
	ok, badSeq, err := VerifyChain(chain)
	if ok || badSeq != 2 || err == nil {
		t.Fatalf("Manipulation bei Seq 2 wurde nicht erkannt: ok=%v seq=%d err=%v", ok, badSeq, err)
	}
}
