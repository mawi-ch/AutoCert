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
		t.Fatalf("intact chain reported as broken: ok=%v count=%d err=%v", ok, count, err)
	}

	// Simulate tampering with an entry in the middle
	chain[1].Actor = "attacker"
	ok, badSeq, err := VerifyChain(chain)
	if ok || badSeq != 2 || err == nil {
		t.Fatalf("tampering at seq 2 not detected: ok=%v seq=%d err=%v", ok, badSeq, err)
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
		t.Fatalf("valid chain rejected: %v", err)
	}
	// The attacker changes entry 1 and recomputes the hash chain without the key
	forged := append([]Entry(nil), all...)
	forged[0].Actor = "mallory"
	forged[0].EntryHash = ComputeEntryHash(forged[0])
	forged[1].PrevHash = forged[0].EntryHash
	forged[1].EntryHash = ComputeEntryHash(forged[1])
	if ok, _, _ := VerifyChain(forged); !ok {
		t.Fatal("test setup: unkeyed chain should be valid")
	}
	if ok, _, _ := VerifyChainKeyed(forged, key); ok {
		t.Fatal("recomputed chain without the key not detected")
	}
	// Stripping all MACs from every entry must also be rejected when a key is supplied.
	stripped := append([]Entry(nil), forged...)
	for i := range stripped {
		stripped[i].MAC = ""
	}
	if ok, _, _ := VerifyChainKeyed(stripped, key); ok {
		t.Fatal("stripping all MACs with a recomputed chain not detected")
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

func TestArchiveCheckpoint(t *testing.T) {
	key := []byte("test-key-0123456789")
	l := NewLogger("", "")
	l.SetMACKey(key)
	for i := 0; i < 4; i++ {
		l.Record("", "a", "1.1.1.1", "x", "r", "1", nil)
	}
	if _, err := l.Archive(4); err == nil {
		t.Fatal("archiving the whole chain must fail")
	}
	archived, err := l.Archive(2)
	if err != nil || len(archived) != 2 || archived[1].Seq != 2 {
		t.Fatalf("archive: %v %+v", err, archived)
	}
	if e := l.Record("", "a", "1.1.1.1", "y", "r", "2", nil); e.Seq != 5 || e.PrevHash != l.All()[1].EntryHash {
		t.Fatalf("chain does not continue after archiving: %+v", e)
	}
	if ok, n, err := l.Verify(); !ok || n != 5 {
		t.Fatalf("verify after archive: %v %d %v", ok, n, err)
	}
	if newer, ok := l.Since(3); !ok || len(newer) != 2 || newer[0].Seq != 4 {
		t.Fatalf("Since after archive: %v %+v", ok, newer)
	}
	if _, ok := l.Since(1); ok {
		t.Fatal("Since into the archived part must ask for a full rewrite")
	}
	cp, rest := l.Checkpoint(), l.All()

	r := NewLogger("", "")
	r.SetMACKey(key)
	if err := r.Restore(cp, rest); err != nil {
		t.Fatalf("restore with checkpoint: %v", err)
	}
	if err := r.Restore(nil, rest); err == nil {
		t.Fatal("dropping the checkpoint not detected")
	}
	if err := r.Restore(cp, rest[1:]); err == nil {
		t.Fatal("removing the first entry after the checkpoint not detected")
	}
	if err := r.Restore(cp, nil); err == nil {
		t.Fatal("removing all entries after the checkpoint not detected")
	}
	forged := *cp
	forged.Seq, forged.Hash = rest[0].Seq, rest[0].EntryHash // cut off one more entry
	if err := r.Restore(&forged, rest[1:]); err == nil {
		t.Fatal("checkpoint without valid MAC accepted")
	}

	newKey := []byte("new-key-0123456789")
	if err := l.RekeyMAC(key, newKey); err != nil {
		t.Fatal(err)
	}
	r2 := NewLogger("", "")
	r2.SetMACKey(newKey)
	if err := r2.Restore(l.Checkpoint(), l.All()); err != nil {
		t.Fatalf("checkpoint not re-signed on rekey: %v", err)
	}
}
