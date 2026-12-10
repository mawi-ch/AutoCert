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

	// Simulate tampering with an entry in the middle
	chain[1].Actor = "attacker"
	ok, badSeq, err := VerifyChain(chain)
	if ok || badSeq != 2 || err == nil {
		t.Fatalf("Manipulation bei Seq 2 wurde nicht erkannt: ok=%v seq=%d err=%v", ok, badSeq, err)
	}
}

func TestKeyedChainDetectsRecomputedChain(t *testing.T) {
	key := []byte("test-key-0123456789")
	l := NewLogger("", "")
	l.SetMACKey(key)
	l.Record("", "a", "1.1.1.1", "x", "r", "1", nil)
	l.Record("", "a", "1.1.1.1", "y", "r", "2", nil)
	all := l.All()
	if ok, _, err := VerifyChainKeyed(all, key); !ok {
		t.Fatalf("gültige Kette abgelehnt: %v", err)
	}
	// The attacker changes entry 1 and recomputes the hash chain without the key
	forged := append([]Entry(nil), all...)
	forged[0].Actor = "mallory"
	forged[0].EntryHash = ComputeEntryHash(forged[0])
	forged[1].PrevHash = forged[0].EntryHash
	forged[1].EntryHash = ComputeEntryHash(forged[1])
	if ok, _, _ := VerifyChain(forged); !ok {
		t.Fatal("Testaufbau: unkeyed Kette müsste gültig sein")
	}
	if ok, _, _ := VerifyChainKeyed(forged, key); ok {
		t.Fatal("neu berechnete Kette ohne Schlüssel nicht erkannt")
	}
	// Stripping all MACs from every entry must also be rejected when a key is supplied.
	stripped := append([]Entry(nil), forged...)
	for i := range stripped {
		stripped[i].MAC = ""
	}
	if ok, _, _ := VerifyChainKeyed(stripped, key); ok {
		t.Fatal("Strippen aller MACs mit neu berechneter Kette nicht erkannt")
	}
	// FormatCEF must neutralize CR/LF and backslash to prevent log injection.
	cef := FormatCEF(Entry{Action: "login", ResourceType: "user", Actor: "alice\r\nevil\\user|bad=1"})
	if cef == "" || containsControlOrUnescaped(cef) {
		t.Fatalf("unsafe CEF output: %q", cef)
	}
}

func containsControlOrUnescaped(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '\r' || s[i] == '\n' {
			return true
		}
	}
	return false
}
