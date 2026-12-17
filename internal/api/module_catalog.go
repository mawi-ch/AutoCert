package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"reflect"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/audit"
	"github.com/mawi-ch/AutoCert/internal/auth"
	"github.com/mawi-ch/AutoCert/internal/i18n"
	"github.com/mawi-ch/AutoCert/internal/modules"
	"github.com/mawi-ch/AutoCert/internal/modules/seed"
	"github.com/mawi-ch/AutoCert/internal/store"
)

// Built-in types that became official modules (github.com/mawi-ch/AutoCert-Modules). Existing targets and DNS
// providers are switched at startup; the module fields keep the old names, so stored credentials stay valid.
var (
	legacyTargetModules = map[string]string{
		"fortigate":       "module:autocert.fortigate",
		"fortimail":       "module:autocert.fortimail",
		"fortipam":        "module:autocert.fortipam",
		"netscaler":       "module:autocert.netscaler",
		"paloalto_panos":  "module:autocert.paloalto-panos",
		"sophos_sfos":     "module:autocert.sophos-sfos",
		"kemp_loadmaster": "module:autocert.kemp-loadmaster",
		"f5_bigip":        "module:autocert.f5-bigip",
		"synology_dsm":    "module:autocert.synology-dsm",
		"proxmox_ve":      "module:autocert.proxmox-ve",
		"proxmox_pbs":     "module:autocert.proxmox-pbs",
		"vmware_vcenter":  "module:autocert.vmware-vcenter",
	}
	legacyDNSModules = map[string]string{
		"cloudflare": "module:autocert.cloudflare",
		"infomaniak": "module:autocert.infomaniak",
		"hetzner":    "module:autocert.hetzner",
		"ionos":      "module:autocert.ionos",
		"azure":      "module:autocert.azure-dns",
		"powerdns":   "module:autocert.powerdns",
		"infoblox":   "module:autocert.powerdns", // the old "infoblox" type always spoke the PowerDNS API
		"netcup":     "module:autocert.netcup",
		"exoscale":   "module:autocert.exoscale",
	}
	legacyDNSRenames = map[string]map[string]string{
		"powerdns": {"server_url": "base_url"},
		"infoblox": {"server_url": "base_url"},
	}
)

const systemActor = "system"

func systemScope() store.AccessScope {
	return store.AccessScope{IsSuperAdmin: true, Actor: systemActor}
}

func bundledCatalog() (*modules.Catalog, error) {
	b, err := seed.FS.ReadFile("catalog.json")
	if err != nil {
		return nil, err
	}
	return modules.ParseCatalog(b)
}

func bundledModule(e modules.CatalogEntry) ([]byte, error) {
	b, err := seed.FS.ReadFile(e.Asset)
	if err != nil {
		return nil, err
	}
	if err := modules.CheckCatalogZip(e, b); err != nil {
		return nil, err
	}
	return b, nil
}

func officiallySigned(m *store.Module) bool {
	return m.Signature != "" && modules.Verify(modules.OfficialKeyHex, m.Manifest, m.Signature)
}

// repairManifestBytes restores the signed bytes of official modules that older versions stored re-formatted (a
// compacted json.RawMessage, which no longer matched the signature after a restart). Only when the stored manifest
// has the same content and signature as the bundled package: anything else stays as it is and shows as unsigned.
func repairManifestBytes(repo *store.Repository, cat *modules.Catalog) {
	scope := systemScope()
	for _, e := range cat.Modules {
		m, err := repo.GetModule(scope, e.ID)
		if err != nil || officiallySigned(m) {
			continue
		}
		data, err := bundledModule(e)
		if err != nil {
			continue
		}
		pkg, err := modules.ReadZip(data)
		if err != nil || pkg.Signature != m.Signature || !modules.Verify(modules.OfficialKeyHex, pkg.Manifest, pkg.Signature) ||
			!sameJSON(m.Manifest, pkg.Manifest) {
			continue
		}
		m.Manifest = pkg.Manifest
		if sameJSON(m.ActiveManifest, pkg.Manifest) {
			m.ActiveManifest = pkg.Manifest
		}
		if err := repo.SaveModule(scope, m); err != nil {
			log.Printf("[Module] %s: signed manifest not restored: %v", m.ID, err)
			continue
		}
		log.Printf("[Module] %s: signed manifest bytes restored", m.ID)
	}
}

// sameJSON reports whether a and b decode to the same JSON document: the old save also escaped &, < and > (& …).
func sameJSON(a, b []byte) bool {
	var va, vb any
	da, db := json.NewDecoder(bytes.NewReader(a)), json.NewDecoder(bytes.NewReader(b))
	da.UseNumber()
	db.UseNumber()
	return len(a) > 0 && da.Decode(&va) == nil && db.Decode(&vb) == nil && reflect.DeepEqual(va, vb)
}

// SetupOfficialModules runs at startup before LoadActiveModules: it installs missing bundled modules (newer bundled
// versions of official modules become pending updates), switches legacy built-in types to their modules and
// activates official modules that targets or DNS providers use. Errors are logged, startup continues.
func SetupOfficialModules(repo *store.Repository, auditLog *audit.Logger) {
	scope := systemScope()
	cat, err := bundledCatalog()
	if err != nil {
		log.Printf("[Module] bundled catalog unreadable: %v", err)
		return
	}
	repairManifestBytes(repo, cat)
	for _, e := range cat.Modules {
		old, getErr := repo.GetModule(scope, e.ID)
		if getErr == nil && !(old.Kind == e.Kind && officiallySigned(old) && modules.NewerVersion(e.Version, old.Version)) {
			continue
		}
		data, err := bundledModule(e)
		if err != nil {
			log.Printf("[Module] bundled %s skipped: %v", e.ID, err)
			continue
		}
		pkg, err := modules.ReadZip(data)
		if err != nil {
			log.Printf("[Module] bundled %s skipped: %v", e.ID, err)
			continue
		}
		m := &store.Module{ID: e.ID}
		if getErr == nil {
			m = old
		}
		m.Kind, m.Version, m.Name, m.Publisher = e.Kind, e.Version, e.Name, "AutoCert"
		if mf, err := modules.Parse(pkg.Manifest); err == nil {
			m.Publisher = mf.Publisher
		}
		m.Manifest, m.Signature, m.Readme, m.Source = pkg.Manifest, pkg.Signature, pkg.Readme, "bundled"
		m.InstalledBy, m.InstalledAt = systemActor, time.Now().UTC()
		if err := repo.SaveModule(scope, m); err != nil {
			log.Printf("[Module] bundled %s not saved: %v", e.ID, err)
			continue
		}
		auditLog.Record("", systemActor, "127.0.0.1", "module.installed", "module", m.ID,
			map[string]string{"version": m.Version, "kind": m.Kind, "sha256": modules.SHA256(m.Manifest), "source": "bundled", "signed_by": modules.OfficialKeyName})
	}

	changes, err := repo.MigrateLegacyTypes(legacyTargetModules, legacyDNSModules, legacyDNSRenames)
	if err != nil {
		log.Printf("[Module] migration of built-in types failed: %v", err)
	}
	for _, c := range changes {
		details := map[string]string{"from": c.From, "to": c.To, "name": c.Name}
		if c.CredentialsError != "" {
			details["credentials_error"] = c.CredentialsError
		}
		auditLog.Record(c.TenantID, systemActor, "127.0.0.1", "module.type_migrated", c.Kind, c.ID, details)
		log.Printf("[Module] %s %s switched from %s to %s", c.Kind, c.ID, c.From, c.To)
	}

	for _, m := range repo.ActiveAndInstalledModules() {
		if m.ActiveManifest != nil || !officiallySigned(m) || repo.ModuleUsage(modules.Code(m.ID)) == 0 {
			continue
		}
		if _, err := modules.Parse(m.Manifest); err != nil {
			continue
		}
		now := time.Now().UTC()
		m.ActiveManifest, m.ActiveVersion, m.ActivatedBy, m.ActivatedAt = m.Manifest, m.Version, systemActor, &now
		if err := repo.SaveModule(scope, m); err != nil {
			log.Printf("[Module] %s not activated: %v", m.ID, err)
			continue
		}
		auditLog.Record("", systemActor, "127.0.0.1", "module.activated", "module", m.ID,
			map[string]string{"version": m.Version, "sha256": modules.SHA256(m.Manifest), "signed_by": modules.OfficialKeyName, "reason": "in_use"})
	}
}

func (p *Platform) catalogURL() string {
	if u := p.Repo.ModuleCatalogURL(); u != "" {
		return u
	}
	return modules.DefaultCatalogURL
}

type catalogEntryView struct {
	modules.CatalogEntry
	Description      string `json:"description"`
	InstalledVersion string `json:"installed_version,omitempty"`
	Status           string `json:"status"` // not_installed | installed | update_available
}

// loadCatalog fetches the configured catalog; without access it falls back to the bundled one.
func (p *Platform) loadCatalog(ctx context.Context) (cat *modules.Catalog, source string, fetchErr error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cat, fetchErr = modules.FetchCatalog(ctx, nil, p.catalogURL())
	if fetchErr == nil {
		return cat, "remote", nil
	}
	cat, err := bundledCatalog()
	if err != nil {
		return nil, "", err
	}
	return cat, "bundled", fetchErr
}

func (p *Platform) handleGetModuleCatalog(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	if !p.requireSuper(w, r, claims) {
		return
	}
	cat, source, fetchErr := p.loadCatalog(r.Context())
	if cat == nil {
		p.failErr(w, r, http.StatusBadGateway, fetchErr)
		return
	}
	lang := i18n.FromRequest(r)
	installed := map[string]*store.Module{}
	for _, m := range p.Repo.ActiveAndInstalledModules() {
		installed[m.ID] = m
	}
	out := make([]catalogEntryView, 0, len(cat.Modules))
	for _, e := range cat.Modules {
		v := catalogEntryView{CatalogEntry: e, Description: modules.Text(e.Description, string(lang)), Status: "not_installed"}
		if m, ok := installed[e.ID]; ok {
			v.InstalledVersion, v.Status = m.Version, "installed"
			if modules.NewerVersion(e.Version, m.Version) {
				v.Status = "update_available"
			}
		}
		out = append(out, v)
	}
	resp := map[string]any{"url": p.catalogURL(), "default_url": modules.DefaultCatalogURL, "source": source, "modules": out}
	if fetchErr != nil {
		resp["error"] = i18n.Message(lang, fetchErr)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (p *Platform) handleSetModuleCatalogURL(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	if !p.requireSuper(w, r, claims) {
		return
	}
	var req struct {
		URL string `json:"url"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}
	u := strings.TrimSpace(req.URL)
	if u == modules.DefaultCatalogURL {
		u = ""
	}
	if u != "" && !modules.ValidCatalogURL(u) {
		p.fail(w, r, http.StatusBadRequest, "msg.module.catalog_url", u)
		return
	}
	if err := p.Repo.SetModuleCatalogURL(superScope(claims), u); err != nil {
		p.failErr(w, r, http.StatusInternalServerError, err)
		return
	}
	p.Audit.Record("", claims.Username, auth.ExtractRemoteIP(r).String(), "module.catalog_url_changed", "module_catalog", "", map[string]string{"url": p.catalogURL()})
	w.WriteHeader(http.StatusNoContent)
}

func (p *Platform) downloadCatalogEntry(ctx context.Context, source string, e modules.CatalogEntry) ([]byte, string, error) {
	if source == "remote" {
		dlCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		data, err := modules.FetchCatalogModule(dlCtx, nil, p.catalogURL(), e)
		return data, "catalog:" + p.catalogURL(), err
	}
	data, err := bundledModule(e)
	return data, "bundled", err
}

// handleInstallCatalogModule installs a module from the catalog (inactive or as pending update; approval follows).
func (p *Platform) handleInstallCatalogModule(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	if !p.requireSuper(w, r, claims) {
		return
	}
	id := r.PathValue("id")
	cat, source, _ := p.loadCatalog(r.Context())
	if cat == nil {
		p.fail(w, r, http.StatusNotFound, "msg.store.module_not_found")
		return
	}
	for _, e := range cat.Modules {
		if e.ID != id {
			continue
		}
		data, src, err := p.downloadCatalogEntry(r.Context(), source, e)
		if err != nil {
			p.failErr(w, r, http.StatusBadGateway, err)
			return
		}
		p.installModule(w, r, claims, data, src)
		return
	}
	p.fail(w, r, http.StatusNotFound, "msg.store.module_not_found")
}

// handleUpdateAllCatalogModules downloads and stages updates for all installed modules that have a newer catalog version.
func (p *Platform) handleUpdateAllCatalogModules(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	if !p.requireSuper(w, r, claims) {
		return
	}
	cat, source, fetchErr := p.loadCatalog(r.Context())
	if cat == nil {
		p.failErr(w, r, http.StatusBadGateway, fetchErr)
		return
	}
	installed := map[string]*store.Module{}
	for _, m := range p.Repo.ActiveAndInstalledModules() {
		installed[m.ID] = m
	}
	lang := i18n.FromRequest(r)
	updated := []string{}
	failed := []bulkModuleFailure{}
	for _, e := range cat.Modules {
		old, ok := installed[e.ID]
		if !ok || !modules.NewerVersion(e.Version, old.Version) {
			continue
		}
		data, src, err := p.downloadCatalogEntry(r.Context(), source, e)
		if err != nil {
			failed = append(failed, bulkModuleFailure{ID: e.ID, Error: i18n.Message(lang, err)})
			continue
		}
		if _, _, err := p.saveInstalledModule(r, claims, data, src); err != nil {
			failed = append(failed, bulkModuleFailure{ID: e.ID, Error: i18n.Message(lang, err)})
			continue
		}
		updated = append(updated, e.ID)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"updated": updated,
		"failed":  failed,
	})
}
