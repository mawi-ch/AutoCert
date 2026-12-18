// Package agentrelease provides the signed agent binaries of the server's own version for automatic agent
// updates. The binaries come from the official GitHub release (or an offline import) and are checked against the
// release key before they are stored; agents check them again with their built-in key before installing.
package agentrelease

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/mawi-ch/AutoCert/internal/i18n"
	"github.com/mawi-ch/AutoCert/internal/netguard"
	"github.com/mawi-ch/AutoCert/internal/updater"
)

// DownloadBase is where official releases live; the asset URL is <base>/v<version>/<file>. Replaceable in tests.
var DownloadBase = "https://github.com/mawi-ch/AutoCert/releases/download"

// releasePageBase is the human-readable release page (<base>/v<version>) shown for the offline import.
const releasePageBase = "https://github.com/mawi-ch/AutoCert/releases/tag"

// githubHosts are the hosts a release download may go to (GitHub redirects assets to its CDN).
var githubHosts = []string{"github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com"}

const (
	maxBinary   = 64 << 20
	maxSetFile  = 64 << 10
	fetchExpiry = 10 * time.Minute
)

// Status is what the admin UI shows.
type Status struct {
	Version       string   `json:"version"`        // server version = the only version that is offered
	Ready         bool     `json:"ready"`          // signed binaries are stored and verified
	OSArch        []string `json:"os_arch"`        // platforms in the stored release
	KeyConfigured bool     `json:"key_configured"` // without a release key nothing can be verified
	Source        string   `json:"source"`         // "github" or "import"
	ReleaseURL    string   `json:"release_url"`    // GitHub release page of the server version
}

// Store keeps the verified release of the server version under <dataDir>/agent-releases/<version>/.
type Store struct {
	dir     string
	version string
	pub     ed25519.PublicKey // nil: no release key, updates are impossible
	client  *http.Client

	mu     sync.Mutex
	set    *updater.ReleaseSet
	source string
}

// New opens the store and loads an already stored release of the server version (verified again).
func New(dataDir, version, pubHex string) *Store {
	s := &Store{dir: filepath.Join(dataDir, "agent-releases", version), version: version}
	if pub, err := updater.ParsePublicKey(pubHex); err == nil {
		s.pub = pub
	}
	s.client = &http.Client{
		Timeout: fetchExpiry,
		Transport: &http.Transport{
			DialContext:     netguard.DialContext(15*time.Second, netguard.Options{BlockLoopback: true, BlockPrivate: true}),
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 || !allowedHost(req.URL) {
				return i18n.New("msg.agentrelease.redirect", req.URL.Host)
			}
			return nil
		},
	}
	s.load()
	return s
}

func (s *Store) load() {
	raw, err := os.ReadFile(filepath.Join(s.dir, updater.ReleaseSetFile))
	if err != nil {
		return
	}
	files := map[string][]byte{updater.ReleaseSetFile: raw}
	if rs, err := updater.ParseReleaseSet(raw); err == nil {
		for _, f := range rs.Files {
			if data, err := os.ReadFile(filepath.Join(s.dir, f.File)); err == nil {
				files[f.File] = data
			}
		}
	}
	source, _ := os.ReadFile(filepath.Join(s.dir, "source"))
	if rs, err := s.verify(files); err == nil {
		s.set, s.source = rs, string(source)
	}
}

// Status reports the stored release.
func (s *Store) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Status{Version: s.version, KeyConfigured: s.pub != nil, Source: s.source, ReleaseURL: releasePageBase + "/v" + s.version}
	if s.set != nil {
		st.Ready = true
		for _, f := range s.set.Files {
			st.OSArch = append(st.OSArch, f.OSArch)
		}
	}
	return st
}

// Release returns the verified release, if stored.
func (s *Store) Release() (*updater.ReleaseSet, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.set, s.set != nil
}

// Path returns the stored binary of an os/arch.
func (s *Store) Path(osArch string) (string, bool) {
	rs, ok := s.Release()
	if !ok {
		return "", false
	}
	e, ok := rs.Entry(osArch)
	if !ok {
		return "", false
	}
	return filepath.Join(s.dir, e.File), true
}

// Version is the only version this store provides: the server's own.
func (s *Store) Version() string { return s.version }

// Payload returns the agent_update job payload for an agent: the signed manifest with a download path on the
// agent's own mTLS listener (the agent accepts no other source).
func (s *Store) Payload(osArch, agentID string) ([]byte, bool) {
	rs, ok := s.Release()
	if !ok {
		return nil, false
	}
	e, ok := rs.Entry(osArch)
	if !ok {
		return nil, false
	}
	m, _ := rs.Manifest(osArch, "/agent/v1/"+agentID+"/release/"+e.File)
	b, err := json.Marshal(m)
	return b, err == nil
}

// verify checks agent-release.json and every binary it lists: right version, checksum, signature.
func (s *Store) verify(files map[string][]byte) (*updater.ReleaseSet, error) {
	if s.pub == nil {
		return nil, i18n.New("msg.agentrelease.no_key")
	}
	raw, ok := files[updater.ReleaseSetFile]
	if !ok {
		return nil, i18n.New("msg.agentrelease.set_missing", updater.ReleaseSetFile)
	}
	rs, err := updater.ParseReleaseSet(raw)
	if err != nil {
		return nil, i18n.New("msg.agentrelease.set_invalid", err.Error())
	}
	if rs.Version != s.version {
		return nil, i18n.New("msg.agentrelease.wrong_version", rs.Version, s.version)
	}
	for _, f := range rs.Files {
		data, ok := files[f.File]
		if !ok {
			return nil, i18n.New("msg.agentrelease.file_missing", f.File)
		}
		if err := rs.Verify(s.pub, f.OSArch, data); err != nil {
			return nil, i18n.New("msg.agentrelease.signature", f.File)
		}
	}
	return rs, nil
}

// Import checks uploaded release files (agent-release.json plus binaries) and stores them.
func (s *Store) Import(files map[string][]byte) (*updater.ReleaseSet, error) {
	return s.save(files, "import")
}

// Fetch downloads the release of the server version from GitHub and stores it.
func (s *Store) Fetch(ctx context.Context) (*updater.ReleaseSet, error) {
	if s.pub == nil {
		return nil, i18n.New("msg.agentrelease.no_key")
	}
	base := fmt.Sprintf("%s/v%s/", DownloadBase, url.PathEscape(s.version))
	raw, err := s.get(ctx, base+updater.ReleaseSetFile, maxSetFile)
	if err != nil {
		return nil, err
	}
	rs, err := updater.ParseReleaseSet(raw)
	if err != nil {
		return nil, i18n.New("msg.agentrelease.set_invalid", err.Error())
	}
	files := map[string][]byte{updater.ReleaseSetFile: raw}
	for _, f := range rs.Files {
		data, err := s.get(ctx, base+f.File, maxBinary)
		if err != nil {
			return nil, err
		}
		files[f.File] = data
	}
	return s.save(files, "github")
}

func (s *Store) save(files map[string][]byte, source string) (*updater.ReleaseSet, error) {
	rs, err := s.verify(files)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Write into a fresh folder and swap it in, so a stored release is always complete.
	tmp := s.dir + ".tmp"
	_ = os.RemoveAll(tmp)
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		return nil, err
	}
	write := func(name string, data []byte) error { return os.WriteFile(filepath.Join(tmp, name), data, 0o600) }
	if err := write(updater.ReleaseSetFile, files[updater.ReleaseSetFile]); err != nil {
		return nil, err
	}
	for _, f := range rs.Files {
		if err := write(f.File, files[f.File]); err != nil {
			return nil, err
		}
	}
	if err := write("source", []byte(source)); err != nil {
		return nil, err
	}
	_ = os.RemoveAll(s.dir)
	if err := os.Rename(tmp, s.dir); err != nil {
		return nil, err
	}
	s.set, s.source = rs, source
	return rs, nil
}

func (s *Store) get(ctx context.Context, u string, limit int64) ([]byte, error) {
	pu, err := url.Parse(u)
	if err != nil || !allowedHost(pu) {
		return nil, i18n.New("msg.agentrelease.redirect", u)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "AutoCert-Agent-Release")
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, i18n.New("msg.agentrelease.download", pu.Host, err.Error())
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, i18n.New("msg.agentrelease.status", resp.StatusCode, filepath.Base(pu.Path))
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, i18n.New("msg.agentrelease.too_large", filepath.Base(pu.Path))
	}
	return b, nil
}

func allowedHost(u *url.URL) bool {
	if u.Scheme != "https" || u.User != nil {
		return false
	}
	if b, err := url.Parse(DownloadBase); err == nil && b.Host != "github.com" && u.Host == b.Host {
		return true // test server
	}
	return slices.Contains(githubHosts, u.Hostname()) && (u.Port() == "" || u.Port() == "443")
}
