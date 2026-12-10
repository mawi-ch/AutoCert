package api

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/auth"
	"github.com/mawi-ch/AutoCert/internal/i18n"
	"github.com/mawi-ch/AutoCert/internal/modules"
	"github.com/mawi-ch/AutoCert/internal/store"
)

// Modules (declarative target systems and DNS providers): only the GlobalSuperAdmin installs, reviews and activates them.

func superScope(claims *auth.SessionClaims) store.AccessScope {
	return store.AccessScope{IsSuperAdmin: true, Actor: claims.Username}
}

func (p *Platform) requireSuper(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) bool {
	if claims.GlobalRole != "GlobalSuperAdmin" {
		p.fail(w, r, http.StatusForbidden, "msg.api.superadmin_only")
		return false
	}
	return true
}

// LoadActiveModules fills the registry from the state (at startup and after every change). Invalid versions
// are skipped and logged instead of preventing startup.
func LoadActiveModules(repo *store.Repository) {
	var list []*modules.Manifest
	for _, m := range repo.ActiveAndInstalledModules() {
		if m.ActiveManifest == nil {
			continue
		}
		mf, err := modules.Parse(m.ActiveManifest)
		if err != nil {
			log.Printf("[Module] %s skipped: %v", m.ID, err)
			continue
		}
		list = append(list, mf)
	}
	modules.SetActive(list)
}

type moduleView struct {
	ID              string             `json:"id"`
	Kind            string             `json:"kind"`
	Version         string             `json:"version"`
	Name            string             `json:"name"`
	Publisher       string             `json:"publisher"`
	Vendor          string             `json:"vendor,omitempty"`
	Category        string             `json:"category"`
	Description     string             `json:"description"`
	Readme          string             `json:"readme,omitempty"`
	SHA256          string             `json:"sha256"`
	Signed          bool               `json:"signed"`
	SignedBy        string             `json:"signed_by,omitempty"`
	Status          string             `json:"status"` // inactive | active | update_pending
	ActiveVersion   string             `json:"active_version,omitempty"`
	NeedsPrivateKey bool               `json:"needs_private_key"`
	BaseURL         string             `json:"base_url,omitempty"`
	Fields          []string           `json:"fields"`
	Steps           []modules.StepInfo `json:"steps"`
	Usage           int                `json:"usage"`
	Source          string             `json:"source"`
	InstalledBy     string             `json:"installed_by"`
	InstalledAt     time.Time          `json:"installed_at"`
	ActivatedBy     string             `json:"activated_by,omitempty"`
	ActivatedAt     *time.Time         `json:"activated_at,omitempty"`
}

// signer returns the name of the trusted key that signed module.json.
func (p *Platform) signer(manifest []byte, sig string) string {
	if sig == "" {
		return ""
	}
	if modules.Verify(modules.OfficialKeyHex, manifest, sig) {
		return modules.OfficialKeyName
	}
	for _, k := range p.Repo.ListTrustedModuleKeys() {
		if modules.Verify(k.PublicKeyHex, manifest, sig) {
			return k.Name
		}
	}
	return ""
}

func (p *Platform) moduleView(m *store.Module, lang string) moduleView {
	v := moduleView{ID: m.ID, Kind: m.Kind, Version: m.Version, Name: m.Name, Publisher: m.Publisher, Readme: m.Readme,
		SHA256: modules.SHA256(m.Manifest), ActiveVersion: m.ActiveVersion, Usage: p.Repo.ModuleUsage(modules.Code(m.ID)),
		Source: m.Source, InstalledBy: m.InstalledBy, InstalledAt: m.InstalledAt, ActivatedBy: m.ActivatedBy, ActivatedAt: m.ActivatedAt}
	v.SignedBy = p.signer(m.Manifest, m.Signature)
	v.Signed = v.SignedBy != ""
	switch {
	case m.ActiveManifest == nil:
		v.Status = "inactive"
	case string(m.ActiveManifest) != string(m.Manifest):
		v.Status = "update_pending"
	default:
		v.Status = "active"
	}
	if mf, err := modules.Parse(m.Manifest); err == nil {
		v.Description = modules.Text(mf.Description, lang)
		v.NeedsPrivateKey = mf.NeedsPrivateKey
		v.BaseURL = mf.BaseURL
		v.Vendor, v.Category = mf.Vendor, mf.CategoryOrDefault()
		v.Steps = mf.Steps()
		for _, f := range append(mf.ConfigFields, mf.Fields...) {
			v.Fields = append(v.Fields, f.Key)
		}
	}
	return v
}

func (p *Platform) handleListModules(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	if !p.requireSuper(w, r, claims) {
		return
	}
	list, err := p.Repo.ListModules(superScope(claims))
	if err != nil {
		p.failErr(w, r, http.StatusForbidden, err)
		return
	}
	lang := string(i18n.FromRequest(r))
	out := make([]moduleView, 0, len(list))
	for _, m := range list {
		out = append(out, p.moduleView(m, lang))
	}
	writeJSON(w, http.StatusOK, map[string]any{"modules": out, "keys": p.moduleKeys()})
}

type bulkModuleFailure struct {
	ID    string `json:"id"`
	Error string `json:"error"`
}

func (p *Platform) saveInstalledModule(r *http.Request, claims *auth.SessionClaims, zipData []byte, source string) (*store.Module, int, error) {
	pkg, err := modules.ReadZip(zipData)
	if err != nil {
		return nil, http.StatusBadRequest, err
	}
	mf, err := modules.Parse(pkg.Manifest)
	if err != nil {
		return nil, http.StatusBadRequest, err
	}
	scope := superScope(claims)
	m := &store.Module{ID: mf.ID}
	if old, err := p.Repo.GetModule(scope, mf.ID); err == nil {
		if old.Kind != mf.Kind {
			return nil, http.StatusConflict, i18n.New("msg.api.module_kind_changed", mf.ID)
		}
		m = old
	}
	m.Kind, m.Version, m.Name, m.Publisher = mf.Kind, mf.Version, mf.Name, mf.Publisher
	m.Manifest, m.Signature, m.Readme, m.Source = pkg.Manifest, pkg.Signature, pkg.Readme, source
	m.InstalledBy, m.InstalledAt = claims.Username, time.Now().UTC()
	if err := p.Repo.SaveModule(scope, m); err != nil {
		return nil, http.StatusInternalServerError, err
	}
	p.Audit.Record("", claims.Username, auth.ExtractRemoteIP(r).String(), "module.installed", "module", m.ID,
		map[string]string{"version": m.Version, "kind": m.Kind, "sha256": modules.SHA256(m.Manifest), "source": source, "signed_by": p.signer(m.Manifest, m.Signature)})
	return m, http.StatusCreated, nil
}

// installModule checks a package and stores it inactive; a running version stays active until approval.
func (p *Platform) installModule(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, zipData []byte, source string) {
	m, status, err := p.saveInstalledModule(r, claims, zipData, source)
	if err != nil {
		p.failErr(w, r, status, err)
		return
	}
	writeJSON(w, status, p.moduleView(m, string(i18n.FromRequest(r))))
}

func (p *Platform) handleUploadModule(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	if !p.requireSuper(w, r, claims) {
		return
	}
	var req struct {
		ZipBase64 string `json:"zip_base64"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, modules.MaxPackage*4/3+4096)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}
	data, err := base64.StdEncoding.DecodeString(req.ZipBase64)
	if err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}
	p.installModule(w, r, claims, data, "upload")
}

func (p *Platform) handleImportModule(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	if !p.requireSuper(w, r, claims) {
		return
	}
	var req struct {
		Repo string `json:"repo"`
		Tag  string `json:"tag"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}
	req.Repo, req.Tag = strings.TrimSpace(req.Repo), strings.TrimSpace(req.Tag)
	data, err := modules.FetchRelease(r.Context(), nil, req.Repo, req.Tag)
	if err != nil {
		p.failErr(w, r, http.StatusBadGateway, err)
		return
	}
	p.installModule(w, r, claims, data, "github:"+req.Repo+"@"+req.Tag)
}

func (p *Platform) handleActivateModule(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	if !p.requireSuper(w, r, claims) {
		return
	}
	var req struct {
		ConfirmUnsigned bool `json:"confirm_unsigned"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&req)
	scope := superScope(claims)
	m, err := p.Repo.GetModule(scope, r.PathValue("id"))
	if err != nil {
		p.failErr(w, r, http.StatusNotFound, err)
		return
	}
	if _, err := modules.Parse(m.Manifest); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	signedBy := p.signer(m.Manifest, m.Signature)
	if signedBy == "" && !req.ConfirmUnsigned {
		p.fail(w, r, http.StatusBadRequest, "msg.api.module_unsigned_confirm", m.ID)
		return
	}
	now := time.Now().UTC()
	m.ActiveManifest, m.ActiveVersion, m.ActivatedBy, m.ActivatedAt = m.Manifest, m.Version, claims.Username, &now
	if err := p.Repo.SaveModule(scope, m); err != nil {
		p.failErr(w, r, http.StatusInternalServerError, err)
		return
	}
	LoadActiveModules(p.Repo)
	p.Audit.Record("", claims.Username, auth.ExtractRemoteIP(r).String(), "module.activated", "module", m.ID,
		map[string]string{"version": m.Version, "sha256": modules.SHA256(m.Manifest), "signed_by": signedBy, "unsigned_confirmed": boolStr(signedBy == "")})
	writeJSON(w, http.StatusOK, p.moduleView(m, string(i18n.FromRequest(r))))
}

// handleActivatePendingModules approves and activates all signed update_pending modules at once.
// Unsigned updates are never activated in bulk and are returned in skipped_unsigned.
func (p *Platform) handleActivatePendingModules(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	if !p.requireSuper(w, r, claims) {
		return
	}
	scope := superScope(claims)
	lang := i18n.FromRequest(r)
	activated := []string{}
	skippedUnsigned := []string{}
	failed := []bulkModuleFailure{}
	for _, m := range p.Repo.ActiveAndInstalledModules() {
		if m.ActiveManifest == nil || m.Version == m.ActiveVersion {
			continue
		}
		signedBy := p.signer(m.Manifest, m.Signature)
		if signedBy == "" {
			skippedUnsigned = append(skippedUnsigned, m.ID)
			continue
		}
		if _, err := modules.Parse(m.Manifest); err != nil {
			failed = append(failed, bulkModuleFailure{ID: m.ID, Error: i18n.Message(lang, err)})
			continue
		}
		now := time.Now().UTC()
		m.ActiveManifest, m.ActiveVersion, m.ActivatedBy, m.ActivatedAt = m.Manifest, m.Version, claims.Username, &now
		if err := p.Repo.SaveModule(scope, m); err != nil {
			failed = append(failed, bulkModuleFailure{ID: m.ID, Error: i18n.Message(lang, err)})
			continue
		}
		p.Audit.Record("", claims.Username, auth.ExtractRemoteIP(r).String(), "module.activated", "module", m.ID,
			map[string]string{"version": m.Version, "sha256": modules.SHA256(m.Manifest), "signed_by": signedBy, "unsigned_confirmed": "false"})
		activated = append(activated, m.ID)
	}
	if len(activated) > 0 {
		LoadActiveModules(p.Repo)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"activated":        activated,
		"skipped_unsigned": skippedUnsigned,
		"failed":           failed,
	})
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// handleDeactivateModule and handleDeleteModule refuse as long as targets or DNS providers use the module.
func (p *Platform) handleDeactivateModule(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	p.removeModule(w, r, claims, false)
}

func (p *Platform) handleDeleteModule(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	p.removeModule(w, r, claims, true)
}

func (p *Platform) removeModule(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, del bool) {
	if !p.requireSuper(w, r, claims) {
		return
	}
	scope := superScope(claims)
	m, err := p.Repo.GetModule(scope, r.PathValue("id"))
	if err != nil {
		p.failErr(w, r, http.StatusNotFound, err)
		return
	}
	if n := p.Repo.ModuleUsage(modules.Code(m.ID)); n > 0 {
		p.fail(w, r, http.StatusConflict, "msg.api.module_in_use", m.ID, n)
		return
	}
	action := "module.deactivated"
	if del {
		action = "module.removed"
		err = p.Repo.DeleteModule(scope, m.ID)
	} else {
		m.ActiveManifest, m.ActiveVersion, m.ActivatedBy, m.ActivatedAt = nil, "", "", nil
		err = p.Repo.SaveModule(scope, m)
	}
	if err != nil {
		p.failErr(w, r, http.StatusInternalServerError, err)
		return
	}
	LoadActiveModules(p.Repo)
	p.Audit.Record("", claims.Username, auth.ExtractRemoteIP(r).String(), action, "module", m.ID, map[string]string{"version": m.Version})
	w.WriteHeader(http.StatusNoContent)
}

func (p *Platform) handleAddModuleKey(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	if !p.requireSuper(w, r, claims) {
		return
	}
	var req struct {
		Name         string `json:"name"`
		PublicKeyHex string `json:"public_key_hex"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}
	req.Name, req.PublicKeyHex = strings.TrimSpace(req.Name), strings.ToLower(strings.TrimSpace(req.PublicKeyHex))
	if req.Name == "" || len(req.Name) > 80 || !modules.ValidPublicKey(req.PublicKeyHex) {
		p.fail(w, r, http.StatusBadRequest, "msg.api.module_key_invalid")
		return
	}
	k := &store.TrustedModuleKey{ID: store.NewUUID(), Name: req.Name, PublicKeyHex: req.PublicKeyHex, AddedBy: claims.Username, AddedAt: time.Now().UTC()}
	if err := p.Repo.SaveTrustedModuleKey(superScope(claims), k); err != nil {
		p.failErr(w, r, http.StatusInternalServerError, err)
		return
	}
	p.Audit.Record("", claims.Username, auth.ExtractRemoteIP(r).String(), "module.key_added", "module_key", k.ID, map[string]string{"name": k.Name, "key": k.PublicKeyHex})
	writeJSON(w, http.StatusCreated, k)
}

func (p *Platform) handleDeleteModuleKey(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	if !p.requireSuper(w, r, claims) {
		return
	}
	id := r.PathValue("id")
	if err := p.Repo.DeleteTrustedModuleKey(superScope(claims), id); err != nil {
		p.failErr(w, r, http.StatusNotFound, err)
		return
	}
	p.Audit.Record("", claims.Username, auth.ExtractRemoteIP(r).String(), "module.key_removed", "module_key", id, nil)
	w.WriteHeader(http.StatusNoContent)
}

type moduleKeyView struct {
	*store.TrustedModuleKey
	Builtin bool `json:"builtin,omitempty"`
}

// moduleKeys lists the built-in official key first, then the keys added by the superadmin.
func (p *Platform) moduleKeys() []moduleKeyView {
	out := []moduleKeyView{{TrustedModuleKey: &store.TrustedModuleKey{ID: "official", Name: modules.OfficialKeyName, PublicKeyHex: modules.OfficialKeyHex, AddedBy: systemActor}, Builtin: true}}
	for _, k := range p.Repo.ListTrustedModuleKeys() {
		out = append(out, moduleKeyView{TrustedModuleKey: k})
	}
	return out
}
