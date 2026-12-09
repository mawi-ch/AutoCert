package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/mawi-ch/AutoCert/internal/modules"
)

// moduleKeygen creates an Ed25519 key pair for module publishers: the private key (hex seed, 0600) goes to
// keyFile, the public key is printed and entered in AutoCert under "Trusted keys".
func moduleKeygen(keyFile string) error {
	if _, err := os.Stat(keyFile); err == nil {
		return fmt.Errorf("%s already exists", keyFile)
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return err
	}
	if err := os.WriteFile(keyFile, []byte(hex.EncodeToString(priv.Seed())+"\n"), 0o600); err != nil {
		return err
	}
	fmt.Println(hex.EncodeToString(pub))
	return nil
}

// moduleSign checks module.json like the server does and writes module.json.sig next to it.
func moduleSign(keyFile, manifestFile string) error {
	seedHex, err := os.ReadFile(keyFile)
	if err != nil {
		return err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(seedHex)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return errors.New("key file does not contain an Ed25519 seed (64 hex characters)")
	}
	manifest, err := os.ReadFile(manifestFile)
	if err != nil {
		return err
	}
	if _, err := modules.Parse(manifest); err != nil {
		return err
	}
	priv := ed25519.NewKeyFromSeed(seed)
	sigFile := filepath.Join(filepath.Dir(manifestFile), "module.json.sig")
	if err := os.WriteFile(sigFile, []byte(modules.Sign(priv, manifest)+"\n"), 0o644); err != nil {
		return err
	}
	fmt.Printf("%s signed (SHA-256 %s), signature: %s\nPublic key: %s\n", manifestFile, modules.SHA256(manifest), sigFile,
		hex.EncodeToString(priv.Public().(ed25519.PublicKey)))
	return nil
}

// moduleCheck checks module.json locally with the same rules as the server.
func moduleCheck(manifestFile string) error {
	manifest, err := os.ReadFile(manifestFile)
	if err != nil {
		return err
	}
	m, err := modules.Parse(manifest)
	if err != nil {
		return err
	}
	fmt.Printf("%s %s (%s, %s) is valid, SHA-256 %s\n", m.ID, m.Version, m.Kind, m.CategoryOrDefault(), modules.SHA256(manifest))
	for _, s := range m.Steps() {
		var notes []string
		if s.When != "" {
			notes = append(notes, "when "+s.When)
		}
		if s.Foreach != "" {
			notes = append(notes, "foreach "+s.Foreach)
		}
		if s.ContinueOnError {
			notes = append(notes, "continue on error")
		}
		if s.Auth != "" {
			notes = append(notes, "auth "+s.Auth)
		}
		if s.AuthHost != "" {
			notes = append(notes, "token from "+s.AuthHost)
		}
		line := fmt.Sprintf("  %-8s %-6s %s", s.Action, s.Method, s.Path)
		if len(notes) > 0 {
			line += "  [" + strings.Join(notes, ", ") + "]"
		}
		fmt.Println(line)
	}
	return nil
}
