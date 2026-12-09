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

// moduleTest runs module.test.json of a module folder against a local mock server.
func moduleTest(dir string) error {
	manifest, err := os.ReadFile(filepath.Join(dir, "module.json"))
	if err != nil {
		return err
	}
	m, err := modules.Parse(manifest)
	if err != nil {
		return err
	}
	tests, err := os.ReadFile(filepath.Join(dir, "module.test.json"))
	if err != nil {
		return err
	}
	failures, err := m.SelfTest(tests)
	if err != nil {
		return fmt.Errorf("%s: module.test.json: %w", m.ID, err)
	}
	for _, f := range failures {
		fmt.Printf("FAIL %s: %s\n", m.ID, f)
	}
	if len(failures) > 0 {
		return fmt.Errorf("%s: %d failures", m.ID, len(failures))
	}
	fmt.Printf("ok   %s %s\n", m.ID, m.Version)
	return nil
}

// modulePack writes <id>.zip of a module folder into outDir.
func modulePack(dir, outDir string) error {
	data, m, err := modules.Pack(dir)
	if err != nil {
		return fmt.Errorf("%s: %w", dir, err)
	}
	out := filepath.Join(outDir, modules.AssetFor(m.ID))
	if err := os.WriteFile(out, data, 0o644); err != nil {
		return err
	}
	fmt.Printf("%s %s -> %s\n", m.ID, m.Version, out)
	return nil
}

// moduleCatalog writes catalog.json for all module ZIPs in dir.
func moduleCatalog(dir string) error {
	zips, err := filepath.Glob(filepath.Join(dir, "*.zip"))
	if err != nil {
		return err
	}
	cat := modules.Catalog{Schema: 1, Modules: []modules.CatalogEntry{}}
	for _, z := range zips {
		data, err := os.ReadFile(z)
		if err != nil {
			return err
		}
		e, err := modules.CatalogEntryFor(data)
		if err != nil {
			return fmt.Errorf("%s: %w", z, err)
		}
		if filepath.Base(z) != e.Asset {
			return fmt.Errorf("%s: file name must be %s", z, e.Asset)
		}
		cat.Modules = append(cat.Modules, e)
	}
	modules.SortCatalog(&cat)
	out, _ := json.MarshalIndent(cat, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "catalog.json"), append(out, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Printf("catalog.json: %d modules\n", len(cat.Modules))
	return nil
}
