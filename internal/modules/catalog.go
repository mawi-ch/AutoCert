package modules

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/i18n"
	"github.com/mawi-ch/AutoCert/internal/netguard"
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

// OfficialKeyName and OfficialKeyHex identify the publisher key of the official modules
// (github.com/mawi-ch/AutoCert-Modules). It is built in and always trusted; approval stays mandatory.
const (
	OfficialKeyName = "AutoCert official"
	OfficialKeyHex  = "1d103405e0dd56ed8f4d9e9483d22919b9eab141073f1594d30bd56a40c3b7ba"
)

// DefaultCatalogURL is the catalog of the latest official release; a mirror can replace it.
const DefaultCatalogURL = "https://github.com/mawi-ch/AutoCert-Modules/releases/latest/download/catalog.json"

const maxCatalog = 1 << 20

// ParseCatalog reads catalog.json and drops entries with an invalid ID or asset name.
func ParseCatalog(data []byte) (*Catalog, error) {
	var c Catalog
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, i18n.New("msg.module.catalog_unreadable", err)
	}
	if c.Schema != 1 {
		return nil, i18n.New("msg.module.catalog_schema", c.Schema)
	}
	out := c.Modules[:0]
	for _, e := range c.Modules {
		if idRe.MatchString(e.ID) && e.Asset == AssetFor(e.ID) && (e.Kind == KindTarget || e.Kind == KindDNS) {
			out = append(out, e)
		}
	}
	c.Modules = out
	SortCatalog(&c)
	return &c, nil
}

// ValidCatalogURL accepts https URLs without credentials that end in /catalog.json.
func ValidCatalogURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.User == nil && u.Host != "" && u.RawQuery == "" && u.Fragment == "" &&
		strings.HasSuffix(u.Path, "/catalog.json")
}

// AssetURL is the download URL of a module ZIP next to catalog.json.
func AssetURL(catalogURL, id string) string {
	return strings.TrimSuffix(catalogURL, "catalog.json") + url.PathEscape(AssetFor(id))
}

// httpsGet downloads at most limit bytes; redirects must stay on https.
func httpsGet(ctx context.Context, client *http.Client, u string, limit int64) ([]byte, error) {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	c := *client
	if c.Transport == nil {
		c.Transport = &http.Transport{
			Proxy:           netguard.Proxy(netguard.Options{BlockLoopback: true, BlockPrivate: true}),
			DialContext:     netguard.Dialer(15*time.Second, netguard.Options{BlockLoopback: true, BlockPrivate: true}).DialContext,
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		}
	}
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 || req.URL.Scheme != "https" || req.URL.User != nil {
			return i18n.New("msg.module.redirect", req.URL.Host)
		}
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "AutoCert-Module-Catalog")
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, i18n.New("msg.module.download_status", resp.StatusCode, req.URL.Host)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, invalid("msg.module.download_too_large")
	}
	return b, nil
}

// FetchCatalog downloads and parses catalog.json.
func FetchCatalog(ctx context.Context, client *http.Client, catalogURL string) (*Catalog, error) {
	if !ValidCatalogURL(catalogURL) {
		return nil, i18n.New("msg.module.catalog_url", catalogURL)
	}
	b, err := httpsGet(ctx, client, catalogURL, maxCatalog)
	if err != nil {
		return nil, err
	}
	return ParseCatalog(b)
}

// FetchCatalogModule downloads the ZIP of a catalog entry and checks it against the catalog hashes.
func FetchCatalogModule(ctx context.Context, client *http.Client, catalogURL string, e CatalogEntry) ([]byte, error) {
	if !ValidCatalogURL(catalogURL) {
		return nil, i18n.New("msg.module.catalog_url", catalogURL)
	}
	b, err := httpsGet(ctx, client, AssetURL(catalogURL, e.ID), MaxPackage)
	if err != nil {
		return nil, err
	}
	if err := CheckCatalogZip(e, b); err != nil {
		return nil, err
	}
	return b, nil
}

// CheckCatalogZip verifies that a ZIP matches its catalog entry (asset hash, module ID and manifest hash).
func CheckCatalogZip(e CatalogEntry, zipData []byte) error {
	sum := sha256.Sum256(zipData)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), e.AssetSHA256) {
		return invalid("msg.module.catalog_hash", e.ID)
	}
	p, err := ReadZip(zipData)
	if err != nil {
		return err
	}
	m, err := Parse(p.Manifest)
	if err != nil {
		return err
	}
	if m.ID != e.ID || !strings.EqualFold(SHA256(p.Manifest), e.ManifestSHA256) {
		return invalid("msg.module.catalog_hash", e.ID)
	}
	return nil
}

// NewerVersion reports whether version a is higher than b (dotted numbers; non-numeric parts compare as text).
func NewerVersion(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < max(len(pa), len(pb)); i++ {
		var x, y string
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		if x == y {
			continue
		}
		nx, ex := strconv.Atoi(x)
		ny, ey := strconv.Atoi(y)
		if ex == nil && ey == nil {
			return nx > ny
		}
		return x > y
	}
	return false
}
