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

// moduleKeygen erzeugt ein Ed25519-Schlüsselpaar für Modul-Herausgeber: privater Schlüssel (Hex-Seed, 0600) in
// keyFile, der öffentliche wird ausgegeben und in AutoCert unter "Vertrauenswürdige Schlüssel" eingetragen.
func moduleKeygen(keyFile string) error {
	if _, err := os.Stat(keyFile); err == nil {
		return fmt.Errorf("%s existiert bereits", keyFile)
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

// moduleSign prüft module.json wie der Server und schreibt module.json.sig daneben.
func moduleSign(keyFile, manifestFile string) error {
	seedHex, err := os.ReadFile(keyFile)
	if err != nil {
		return err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(seedHex)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return errors.New("Schlüsseldatei enthält keinen Ed25519-Seed (64 Hex-Zeichen)")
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
	fmt.Printf("%s signiert (SHA-256 %s), Signatur: %s\nÖffentlicher Schlüssel: %s\n", manifestFile, modules.SHA256(manifest), sigFile,
		hex.EncodeToString(priv.Public().(ed25519.PublicKey)))
	return nil
}

// moduleCheck prüft module.json lokal mit denselben Regeln wie der Server.
func moduleCheck(manifestFile string) error {
	manifest, err := os.ReadFile(manifestFile)
	if err != nil {
		return err
	}
	m, err := modules.Parse(manifest)
	if err != nil {
		return err
	}
	fmt.Printf("%s %s (%s) ist gültig, SHA-256 %s\n", m.ID, m.Version, m.Kind, modules.SHA256(manifest))
	for _, s := range m.Steps() {
		fmt.Printf("  %-8s %-6s %s\n", s.Action, s.Method, s.Path)
	}
	return nil
}
