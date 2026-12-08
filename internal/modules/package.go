package modules

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	MaxPackage      = 1 << 20 // gepackt
	maxUnpacked     = 2 << 20 // entpackt, Schutz vor Zip-Bomben
	maxEntries      = 5
	AssetName       = "autocert-module.zip"
	signaturePrefix = "autocert-module:"
)

var allowedEntries = []string{"module.json", "module.json.sig", "README.md"}

// Package ist der geprüfte Inhalt eines Modul-ZIPs.
type Package struct {
	Manifest  []byte
	Signature string
	Readme    string
}

// ReadZip entpackt ein Modul-ZIP: nur module.json, module.json.sig und README.md, flach, mit Größengrenzen.
func ReadZip(data []byte) (*Package, error) {
	if len(data) > MaxPackage {
		return nil, invalid("ZIP größer als 1 MB")
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, invalid("kein gültiges ZIP: %v", err)
	}
	if len(zr.File) > maxEntries {
		return nil, invalid("ZIP enthält mehr als %d Einträge", maxEntries)
	}
	var total int64
	p := &Package{}
	seen := map[string]bool{}
	for _, f := range zr.File {
		if strings.ContainsAny(f.Name, `/\`) || strings.Contains(f.Name, "..") || !slices.Contains(allowedEntries, f.Name) || seen[f.Name] {
			return nil, invalid("unerlaubter Eintrag %q im ZIP (erlaubt: %s, ohne Ordner)", f.Name, strings.Join(allowedEntries, ", "))
		}
		seen[f.Name] = true
		rc, err := f.Open()
		if err != nil {
			return nil, invalid("%s: %v", f.Name, err)
		}
		// Die Angabe im ZIP-Verzeichnis kann lügen: tatsächlich gelesene Bytes zählen.
		b, err := io.ReadAll(io.LimitReader(rc, maxUnpacked-total+1))
		rc.Close()
		if err != nil {
			return nil, invalid("%s: %v", f.Name, err)
		}
		total += int64(len(b))
		if total > maxUnpacked {
			return nil, invalid("ZIP entpackt größer als 2 MB")
		}
		switch f.Name {
		case "module.json":
			p.Manifest = b
		case "module.json.sig":
			p.Signature = strings.TrimSpace(string(b))
		case "README.md":
			p.Readme = string(b)
		}
	}
	if p.Manifest == nil {
		return nil, invalid("module.json fehlt im ZIP")
	}
	return p, nil
}

// SHA256 liefert den Hash von module.json (hex) – Grundlage für Signatur und Anzeige.
func SHA256(manifest []byte) string {
	s := sha256.Sum256(manifest)
	return hex.EncodeToString(s[:])
}

func signMessage(manifest []byte) []byte { return []byte(signaturePrefix + SHA256(manifest)) }

// Sign signiert module.json (Ed25519, Base64) – für Herausgeber, über autocert-cli module sign.
func Sign(priv ed25519.PrivateKey, manifest []byte) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, signMessage(manifest)))
}

// Verify prüft eine Signatur gegen einen öffentlichen Schlüssel (hex).
func Verify(pubHex string, manifest []byte, sigB64 string) bool {
	pub, err := hex.DecodeString(strings.TrimSpace(pubHex))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sigB64))
	if err != nil {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub), signMessage(manifest), sig)
}

// ValidPublicKey prüft einen Ed25519-Schlüssel in Hex.
func ValidPublicKey(pubHex string) bool {
	b, err := hex.DecodeString(strings.TrimSpace(pubHex))
	return err == nil && len(b) == ed25519.PublicKeySize
}

var (
	repoRe      = regexp.MustCompile(`^[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}$`)
	tagRe       = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	githubHosts = []string{"api.github.com", "github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com"}
)

// GitHubAPI ist die Basis-URL der GitHub-API (in Tests ersetzbar).
var GitHubAPI = "https://api.github.com"

// FetchRelease lädt das Asset autocert-module.zip eines GitHub-Releases (nur HTTPS, nur GitHub-Hosts).
func FetchRelease(ctx context.Context, client *http.Client, repo, tag string) ([]byte, error) {
	if !repoRe.MatchString(repo) || !tagRe.MatchString(tag) || strings.Contains(repo, "..") {
		return nil, invalid("Repository %q oder Tag %q ungültig (Form besitzer/name, Tag z. B. v1.0.0)", repo, tag)
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	c := *client
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 || !allowedHost(req.URL) {
			return fmt.Errorf("Weiterleitung auf %s nicht erlaubt", req.URL.Host)
		}
		return nil
	}
	get := func(u string, accept string) ([]byte, error) {
		pu, err := url.Parse(u)
		if err != nil || !allowedHost(pu) {
			return nil, invalid("Adresse %q ist kein GitHub-Host", u)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", accept)
		req.Header.Set("User-Agent", "AutoCert-Module-Import")
		resp, err := c.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, invalid("GitHub antwortet HTTP %d für %s", resp.StatusCode, pu.Path)
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, MaxPackage+1))
		if err != nil {
			return nil, err
		}
		if len(b) > MaxPackage {
			return nil, invalid("Download größer als 1 MB")
		}
		return b, nil
	}
	meta, err := get(fmt.Sprintf("%s/repos/%s/releases/tags/%s", GitHubAPI, repo, url.PathEscape(tag)), "application/vnd.github+json")
	if err != nil {
		return nil, err
	}
	var rel struct {
		Assets []struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(meta, &rel); err != nil {
		return nil, invalid("GitHub-Antwort unlesbar: %v", err)
	}
	for _, a := range rel.Assets {
		if a.Name == AssetName {
			return get(a.URL, "application/octet-stream")
		}
	}
	return nil, invalid("Release %s@%s hat kein Asset %s", repo, tag, AssetName)
}

func allowedHost(u *url.URL) bool {
	if u.Scheme != "https" || u.User != nil {
		return false
	}
	if GitHubAPI != "https://api.github.com" { // Test-Server
		if t, err := url.Parse(GitHubAPI); err == nil && u.Host == t.Host {
			return true
		}
	}
	return slices.Contains(githubHosts, u.Hostname()) && (u.Port() == "" || u.Port() == "443")
}

// Registry hält die aktivierten Module; Solver und Connector schlagen hier nach.
var registry = struct {
	sync.RWMutex
	m map[string]*Manifest
}{m: map[string]*Manifest{}}

// SetActive ersetzt die aktiven Module (beim Start und nach jeder Aktivierung/Deaktivierung).
func SetActive(list []*Manifest) {
	m := map[string]*Manifest{}
	for _, x := range list {
		m[x.Kind+"/"+x.ID] = x
	}
	registry.Lock()
	registry.m = m
	registry.Unlock()
}

// Lookup liefert ein aktives Modul.
func Lookup(kind, id string) (*Manifest, bool) {
	registry.RLock()
	defer registry.RUnlock()
	m, ok := registry.m[kind+"/"+id]
	return m, ok
}

// Active listet die aktiven Module einer Art, sortiert nach Name.
func Active(kind string) []*Manifest {
	registry.RLock()
	defer registry.RUnlock()
	var out []*Manifest
	for _, m := range registry.m {
		if m.Kind == kind {
			out = append(out, m)
		}
	}
	slices.SortFunc(out, func(a, b *Manifest) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// Code ist der Connector- bzw. Provider-Code eines Moduls.
func Code(id string) string { return "module:" + id }

// IDFromCode liefert die Modul-ID aus "module:<id>".
func IDFromCode(code string) (string, bool) { return strings.CutPrefix(code, "module:") }
