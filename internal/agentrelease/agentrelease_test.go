package agentrelease

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mawi-ch/AutoCert/internal/updater"
)

// signedRelease returns the files of a signed release (agent-release.json plus two binaries).
func signedRelease(t *testing.T, priv ed25519.PrivateKey, version string) map[string][]byte {
	t.Helper()
	bins := map[string][]byte{
		"autocert-agent-linux-amd64":       []byte("linux agent " + version),
		"autocert-agent-windows-amd64.exe": []byte("windows agent " + version),
	}
	rs, err := updater.SignReleaseSet(priv, version, bins)
	if err != nil {
		t.Fatal(err)
	}
	set, _ := json.Marshal(rs)
	bins[updater.ReleaseSetFile] = set
	return bins
}

func newKey(t *testing.T) (string, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	return hex.EncodeToString(pub), priv
}

func TestFetchVerifiesAndStores(t *testing.T) {
	pubHex, priv := newKey(t)
	files := signedRelease(t, priv, "1.2.3")
	var paths []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		data, ok := files[filepath.Base(r.URL.Path)]
		if !ok || !strings.HasPrefix(r.URL.Path, "/releases/v1.2.3/") {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(data)
	}))
	defer srv.Close()
	old := DownloadBase
	DownloadBase = srv.URL + "/releases"
	defer func() { DownloadBase = old }()

	dir := t.TempDir()
	s := New(dir, "1.2.3", pubHex)
	s.client.Transport = srv.Client().Transport // the test server listens on loopback, which netguard blocks
	if _, err := s.Fetch(context.Background()); err != nil {
		t.Fatalf("fetch: %v (requests %v)", err, paths)
	}
	st := s.Status()
	if !st.Ready || st.Source != "github" || len(st.OSArch) != 2 || st.ReleaseURL != releasePageBase+"/v1.2.3" {
		t.Fatalf("status after fetch: %+v", st)
	}
	p, ok := s.Path("linux/amd64")
	if b, _ := os.ReadFile(p); !ok || string(b) != "linux agent 1.2.3" {
		t.Fatalf("stored binary: %q %v", b, ok)
	}
	if _, ok := s.Path("linux/arm64"); ok {
		t.Error("no arm64 binary in this release")
	}
	payload, ok := s.Payload("windows/amd64", "agent-1")
	var m updater.ReleaseManifest
	if !ok || json.Unmarshal(payload, &m) != nil || m.DownloadURL != "/agent/v1/agent-1/release/autocert-agent-windows-amd64.exe" || m.Version != "1.2.3" {
		t.Fatalf("payload: %s", payload)
	}

	// A restarted server finds the verified release again.
	if again := New(dir, "1.2.3", pubHex); !again.Status().Ready {
		t.Error("stored release not loaded after restart")
	}
	// Changed on disk: no longer offered.
	_ = os.WriteFile(p, []byte("tampered"), 0o600)
	if again := New(dir, "1.2.3", pubHex); again.Status().Ready {
		t.Error("tampered release must not be loaded")
	}
}

func TestImportRejectsForeignReleases(t *testing.T) {
	pubHex, priv := newKey(t)
	_, otherPriv := newKey(t)
	s := New(t.TempDir(), "1.2.3", pubHex)

	for name, files := range map[string]map[string][]byte{
		"other key":     signedRelease(t, otherPriv, "1.2.3"),
		"other version": signedRelease(t, priv, "1.2.2"),
		"tampered": func() map[string][]byte {
			f := signedRelease(t, priv, "1.2.3")
			f["autocert-agent-linux-amd64"] = []byte("evil")
			return f
		}(),
		"binary missing": func() map[string][]byte {
			f := signedRelease(t, priv, "1.2.3")
			delete(f, "autocert-agent-linux-amd64")
			return f
		}(),
		"no set": {"autocert-agent-linux-amd64": []byte("x")},
	} {
		if _, err := s.Import(files); err == nil {
			t.Errorf("%s: import must fail", name)
		}
	}
	if s.Status().Ready {
		t.Fatal("nothing valid was imported")
	}
	if _, err := s.Import(signedRelease(t, priv, "1.2.3")); err != nil {
		t.Fatalf("valid import: %v", err)
	}
	if st := s.Status(); !st.Ready || st.Source != "import" {
		t.Fatalf("status: %+v", st)
	}

	noKey := New(t.TempDir(), "1.2.3", "")
	if _, err := noKey.Import(signedRelease(t, priv, "1.2.3")); err == nil || noKey.Status().KeyConfigured {
		t.Error("without a release key nothing may be accepted")
	}
}

func TestAllowedHost(t *testing.T) {
	for u, want := range map[string]bool{
		"https://github.com/mawi-ch/AutoCert/releases/download/v1/x": true,
		"https://release-assets.githubusercontent.com/x":             true,
		"http://github.com/x":                                         false,
		"https://github.com:8443/x":                                   false,
		"https://user@github.com/x":                                   false,
		"https://evil.example/x":                                      false,
		"https://github.com.evil.example/x":                           false,
		"https://objects.githubusercontent.com/github-production-x/y": true,
	} {
		pu, _ := url.Parse(u)
		if got := allowedHost(pu); got != want {
			t.Errorf("%s: got %v, want %v", u, got, want)
		}
	}
}
