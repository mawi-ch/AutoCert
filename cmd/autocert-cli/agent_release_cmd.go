package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/mawi-ch/AutoCert/internal/updater"
)

// agentReleaseSign signs the agent binaries of a release and writes agent-release.json next to them.
// The key file holds the Ed25519 seed in hex (as written by module-keygen); run it after Authenticode signing,
// because that changes the .exe.
func agentReleaseSign(keyFile, version string, binaries []string) error {
	seedHex, err := os.ReadFile(keyFile)
	if err != nil {
		return err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(seedHex)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return errors.New("key file does not contain an Ed25519 seed (64 hex characters)")
	}
	if len(binaries) == 0 {
		return errors.New("no agent binaries given")
	}
	files := map[string][]byte{}
	for _, b := range binaries {
		data, err := os.ReadFile(b)
		if err != nil {
			return err
		}
		files[filepath.Base(b)] = data
	}
	priv := ed25519.NewKeyFromSeed(seed)
	rs, err := updater.SignReleaseSet(priv, strings.TrimPrefix(version, "v"), files)
	if err != nil {
		return err
	}
	out, _ := json.MarshalIndent(rs, "", "  ")
	target := filepath.Join(filepath.Dir(binaries[0]), updater.ReleaseSetFile)
	if err := os.WriteFile(target, append(out, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Printf("%s written for %s (%d binaries), public key %s\n", target, rs.Version, len(rs.Files),
		hex.EncodeToString(priv.Public().(ed25519.PublicKey)))
	return nil
}
