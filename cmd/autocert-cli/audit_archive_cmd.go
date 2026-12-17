package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/mawi-ch/AutoCert/internal/audit"
	"github.com/mawi-ch/AutoCert/internal/config"
)

// auditArchiveVerify checks audit archive files offline, oldest first: each file's hash chain, the link from one
// file to the next and, if the master key is available (AUTOCERT_MASTER_KEY_FILE), all MACs.
func auditArchiveVerify(paths []string) error {
	var key []byte
	keyFile := envOr("AUTOCERT_MASTER_KEY_FILE", "./secrets/autocert_master_key")
	if _, err := os.Stat(keyFile); err == nil {
		kek, err := config.LoadOrInitMasterKey(keyFile, false)
		if err != nil {
			return fmt.Errorf("master key %s: %w", keyFile, err)
		}
		key = audit.DeriveAuditMACKey(kek)
	}
	var prev *audit.Checkpoint
	for i, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		var f audit.ArchiveFile
		if err := json.Unmarshal(raw, &f); err != nil {
			return fmt.Errorf("%s: not an audit archive: %w", p, err)
		}
		if i > 0 && (f.Checkpoint == nil || f.Checkpoint.Seq != prev.Seq || f.Checkpoint.Hash != prev.Hash) {
			return fmt.Errorf("%s does not continue %s", p, paths[i-1])
		}
		if ok, at, err := audit.VerifyArchive(f, key); !ok {
			return fmt.Errorf("%s: damaged at sequence %d: %w", p, at, err)
		}
		last := f.Entries[len(f.Entries)-1]
		prev = &audit.Checkpoint{Seq: last.Seq, Hash: last.EntryHash}
		fmt.Printf("OK: %s – entries #%d to #%d\n", p, f.Entries[0].Seq, last.Seq)
	}
	if key == nil {
		return errors.New("hash chain intact, but MACs not checked: master key file not found (AUTOCERT_MASTER_KEY_FILE)")
	}
	fmt.Printf("All MACs valid. Last archived entry: #%d %s (the server's next archive starts after it)\n", prev.Seq, prev.Hash)
	return nil
}
