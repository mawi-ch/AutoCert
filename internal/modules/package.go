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

	"github.com/mawi-ch/AutoCert/internal/i18n"
)

const (
	MaxPackage      = 1 << 20 // gepackt
	maxUnpacked     = 2 << 20 // unpacked, protection against zip bombs
	maxEntries      = 5
	AssetName       = "autocert-module.zip"
	signaturePrefix = "autocert-module:"
)

var allowedEntries = []string{"module.json", "module.json.sig", "README.md"}

// Package is the verified content of a module ZIP.
type Package struct {
	Manifest  []byte
	Signature string
	Readme    string
}

// ReadZip unpacks a module ZIP: only module.json, module.json.sig and README.md, flat, with size limits.
func ReadZip(data []byte) (*Package, error) {
	if len(data) > MaxPackage {
		return nil, invalid("msg.module.zip_too_large")
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, invalid("msg.module.zip_invalid", err)
	}
	if len(zr.File) > maxEntries {
		return nil, invalid("msg.module.zip_too_many", maxEntries)
	}
	var total int64
	p := &Package{}
	seen := map[string]bool{}
	for _, f := range zr.File {
		if strings.ContainsAny(f.Name, `/\`) || strings.Contains(f.Name, "..") || !slices.Contains(allowedEntries, f.Name) || seen[f.Name] {
			return nil, invalid("msg.module.zip_entry", f.Name, strings.Join(allowedEntries, ", "))
		}
		seen[f.Name] = true
		rc, err := f.Open()
		if err != nil {
			return nil, invalid("msg.module.detail", f.Name, err)
		}
		// The size in the ZIP directory can lie: the bytes actually read count.
		b, err := io.ReadAll(io.LimitReader(rc, maxUnpacked-total+1))
		rc.Close()
		if err != nil {
			return nil, invalid("msg.module.detail", f.Name, err)
		}
		total += int64(len(b))
		if total > maxUnpacked {
			return nil, invalid("msg.module.zip_unpacked_too_large")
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
		return nil, invalid("msg.module.zip_no_manifest")
	}
	return p, nil
}

// SHA256 returns the hash of module.json (hex) – basis for signature and display.
func SHA256(manifest []byte) string {
	s := sha256.Sum256(manifest)
	return hex.EncodeToString(s[:])
}

func signMessage(manifest []byte) []byte { return []byte(signaturePrefix + SHA256(manifest)) }

// Sign signs module.json (Ed25519, Base64) – for publishers, via autocert-cli module sign.
func Sign(priv ed25519.PrivateKey, manifest []byte) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, signMessage(manifest)))
}

// Verify checks a signature against a public key (hex).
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

// ValidPublicKey checks an Ed25519 key in hex.
func ValidPublicKey(pubHex string) bool {
	b, err := hex.DecodeString(strings.TrimSpace(pubHex))
	return err == nil && len(b) == ed25519.PublicKeySize
}

var (
	repoRe      = regexp.MustCompile(`^[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}$`)
	tagRe       = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	githubHosts = []string{"api.github.com", "github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com"}
)

// GitHubAPI is the base URL of the GitHub API (replaceable in tests).
var GitHubAPI = "https://api.github.com"

// FetchRelease downloads the asset autocert-module.zip of a GitHub release (HTTPS only, GitHub hosts only).
func FetchRelease(ctx context.Context, client *http.Client, repo, tag string) ([]byte, error) {
	if !repoRe.MatchString(repo) || !tagRe.MatchString(tag) || strings.Contains(repo, "..") {
		return nil, invalid("msg.module.github_ref", repo, tag)
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	c := *client
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 || !allowedHost(req.URL) {
			return i18n.New("msg.module.redirect", req.URL.Host)
		}
		return nil
	}
	get := func(u string, accept string) ([]byte, error) {
		pu, err := url.Parse(u)
		if err != nil || !allowedHost(pu) {
			return nil, invalid("msg.module.github_host", u)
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
			return nil, invalid("msg.module.github_status", resp.StatusCode, pu.Path)
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, MaxPackage+1))
		if err != nil {
			return nil, err
		}
		if len(b) > MaxPackage {
			return nil, invalid("msg.module.download_too_large")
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
		return nil, invalid("msg.module.github_unreadable", err)
	}
	for _, a := range rel.Assets {
		if a.Name == AssetName {
			return get(a.URL, "application/octet-stream")
		}
	}
	return nil, invalid("msg.module.github_asset", repo, tag, AssetName)
}

func allowedHost(u *url.URL) bool {
	if u.Scheme != "https" || u.User != nil {
		return false
	}
	if GitHubAPI != "https://api.github.com" { // test server
		if t, err := url.Parse(GitHubAPI); err == nil && u.Host == t.Host {
			return true
		}
	}
	return slices.Contains(githubHosts, u.Hostname()) && (u.Port() == "" || u.Port() == "443")
}

// Registry holds the activated modules; solver and connector look them up here.
var registry = struct {
	sync.RWMutex
	m map[string]*Manifest
}{m: map[string]*Manifest{}}

// SetActive replaces the active modules (at startup and after every activation/deactivation).
func SetActive(list []*Manifest) {
	m := map[string]*Manifest{}
	for _, x := range list {
		m[x.Kind+"/"+x.ID] = x
	}
	registry.Lock()
	registry.m = m
	registry.Unlock()
}

// Lookup returns an active module.
func Lookup(kind, id string) (*Manifest, bool) {
	registry.RLock()
	defer registry.RUnlock()
	m, ok := registry.m[kind+"/"+id]
	return m, ok
}

// Active lists the active modules of a kind, sorted by name.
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

// Code is the connector or provider code of a module.
func Code(id string) string { return "module:" + id }

// IDFromCode returns the module ID from "module:<id>".
func IDFromCode(code string) (string, bool) { return strings.CutPrefix(code, "module:") }
