package modules

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Catalog is catalog.json of a module release: one entry per module ZIP (asset <id>.zip).
type Catalog struct {
	Schema  int            `json:"schema"`
	Modules []CatalogEntry `json:"modules"`
}

// CatalogEntry describes a module of the catalog.
type CatalogEntry struct {
	ID              string            `json:"id"`
	Kind            string            `json:"kind"`
	Category        string            `json:"category"`
	Vendor          string            `json:"vendor,omitempty"`
	Name            string            `json:"name"`
	Version         string            `json:"version"`
	Description     map[string]string `json:"description,omitempty"`
	NeedsPrivateKey bool              `json:"needs_private_key,omitempty"`
	Asset           string            `json:"asset"`
	AssetSHA256     string            `json:"asset_sha256"`
	ManifestSHA256  string            `json:"manifest_sha256"`
}

// AssetFor is the release asset name of a module.
func AssetFor(id string) string { return id + ".zip" }

// Pack builds the module ZIP from a module folder (module.json, optional module.json.sig and README.md).
func Pack(dir string) ([]byte, *Manifest, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	var m *Manifest
	for _, name := range allowedEntries {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if os.IsNotExist(err) && name != "module.json" {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		if name == "module.json" {
			if m, err = Parse(data); err != nil {
				return nil, nil, err
			}
		}
		w, err := zw.Create(name)
		if err != nil {
			return nil, nil, err
		}
		if _, err := w.Write(data); err != nil {
			return nil, nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, nil, err
	}
	// Same checks as an upload to the server.
	if _, err := ReadZip(buf.Bytes()); err != nil {
		return nil, nil, err
	}
	return buf.Bytes(), m, nil
}

// CatalogEntryFor describes a packed module ZIP.
func CatalogEntryFor(zipData []byte) (CatalogEntry, error) {
	p, err := ReadZip(zipData)
	if err != nil {
		return CatalogEntry{}, err
	}
	m, err := Parse(p.Manifest)
	if err != nil {
		return CatalogEntry{}, err
	}
	sum := sha256.Sum256(zipData)
	return CatalogEntry{ID: m.ID, Kind: m.Kind, Category: m.CategoryOrDefault(), Vendor: m.Vendor, Name: m.Name, Version: m.Version,
		Description: m.Description, NeedsPrivateKey: m.NeedsPrivateKey, Asset: AssetFor(m.ID),
		AssetSHA256: hex.EncodeToString(sum[:]), ManifestSHA256: SHA256(p.Manifest)}, nil
}

// SortCatalog orders entries by kind, category and name so catalog.json is stable.
func SortCatalog(c *Catalog) {
	slices.SortFunc(c.Modules, func(a, b CatalogEntry) int {
		for _, d := range []int{strings.Compare(a.Kind, b.Kind), strings.Compare(a.Category, b.Category), strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))} {
			if d != 0 {
				return d
			}
		}
		return strings.Compare(a.ID, b.ID)
	})
}
