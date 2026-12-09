// Package modules loads declarative extensions (target systems and DNS-01 providers) from a signable
// module.json: form fields plus a fixed sequence of HTTPS calls against exactly one host. Modules contain
// no code; only placeholders {{ns.name|filter}} with names declared up front are allowed. Steps can be
// conditional (when), repeat over the lines of a field (foreach) and authenticate with basic auth, AWS
// Signature V4 or an OAuth2 client-credentials token from a second host that is fixed in the manifest.
package modules

import (
	"bytes"
	"encoding/json"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/mawi-ch/AutoCert/internal/i18n"
)

const (
	KindTarget = "target"
	KindDNS    = "dns"

	maxSteps    = 20
	maxForeach  = 20
	maxBody     = 64 * 1024
	maxManifest = 256 * 1024
)

var (
	idRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,40}\.[a-z0-9][a-z0-9-]{1,40}$`)
	semverRe = regexp.MustCompile(`^\d{1,4}\.\d{1,4}\.\d{1,4}$`)
	keyRe    = regexp.MustCompile(`^[a-z][a-z0-9_]{0,40}$`)
	headerRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	// One segment of a json: extract path: key, index or key[selector=template].
	pathSegRe = regexp.MustCompile(`^([^\[\]]*)(?:\[([A-Za-z0-9_-]{1,64})=(.*)\])?$`)
	// Headers that the HTTP client sets itself or that affect the connection.
	forbiddenHeaders = []string{"host", "content-length", "transfer-encoding", "connection", "upgrade", "te", "trailer", "proxy-authorization"}
	methods          = []string{"GET", "POST", "PUT", "PATCH", "DELETE"}
	certVars         = []string{"pem", "chain", "fullchain", "key", "fullchain_key", "name", "slug", "cn", "serial", "sha256", "sha1"}
	// run: values of the current run, e.g. for unique object names (autocert_{{run.timestamp|raw}}).
	runVars    = []string{"timestamp", "timestamp_compact", "date", "unix"}
	recVars    = []string{"fqdn", "name", "value", "values"}
	pemVars    = []string{"pem", "chain", "fullchain", "key", "fullchain_key"}
	fieldTypes = []string{"", "text", "textarea", "number", "checkbox"}
	authTypes  = []string{"none", "basic", "aws_sigv4", "exoscale_v2", "oauth2_client_credentials"}
	// Categories group modules in the catalog and in the target/DNS forms.
	categories = map[string][]string{
		KindTarget: {"firewall", "loadbalancer", "network", "hypervisor", "server", "storage", "cloud", "devops", "webserver", "other"},
		KindDNS:    {"global", "ch_dach", "other"},
	}
)

// Field is a form field; label and hint per language.
type Field struct {
	Key         string            `json:"key"`
	Label       map[string]string `json:"label"`
	Hint        map[string]string `json:"hint,omitempty"`
	Type        string            `json:"type,omitempty"`
	Secret      bool              `json:"secret,omitempty"`
	Required    bool              `json:"required,omitempty"`
	Placeholder string            `json:"placeholder,omitempty"`
	Default     any               `json:"default,omitempty"`
}

// Auth authenticates requests. All values are templates over cred and cfg (filter raw; token_url: url).
// A step's auth replaces the manifest's; type none switches it off for that step.
type Auth struct {
	Type string `json:"type"`
	// basic
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	// aws_sigv4 (exoscale_v2 uses access_key and secret_key)
	AccessKey    string `json:"access_key,omitempty"`
	SecretKey    string `json:"secret_key,omitempty"`
	SessionToken string `json:"session_token,omitempty"`
	Region       string `json:"region,omitempty"`
	Service      string `json:"service,omitempty"`
	// oauth2_client_credentials: token_url is https://fixed-host/path; only its path may contain placeholders.
	TokenURL     string `json:"token_url,omitempty"`
	ClientID     string `json:"client_id,omitempty"`
	ClientSecret string `json:"client_secret,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

// fields returns the set values by JSON name.
func (a *Auth) fields() map[string]string {
	all := map[string]string{
		"username": a.Username, "password": a.Password,
		"access_key": a.AccessKey, "secret_key": a.SecretKey, "session_token": a.SessionToken, "region": a.Region, "service": a.Service,
		"token_url": a.TokenURL, "client_id": a.ClientID, "client_secret": a.ClientSecret, "scope": a.Scope,
	}
	for k, v := range all {
		if v == "" {
			delete(all, k)
		}
	}
	return all
}

var authFields = map[string]struct{ required, optional []string }{
	"none":                      {},
	"basic":                     {required: []string{"username", "password"}},
	"aws_sigv4":                 {required: []string{"access_key", "secret_key", "region", "service"}, optional: []string{"session_token"}},
	"exoscale_v2":               {required: []string{"access_key", "secret_key"}},
	"oauth2_client_credentials": {required: []string{"token_url", "client_id", "client_secret"}, optional: []string{"scope"}},
}

// Step is an HTTPS call. Path, header values and body are templates.
type Step struct {
	Name            string            `json:"name"`
	When            string            `json:"when,omitempty"`
	Foreach         string            `json:"foreach,omitempty"`
	ContinueOnError bool              `json:"continue_on_error,omitempty"`
	Method          string            `json:"method"`
	Path            string            `json:"path"`
	Auth            *Auth             `json:"auth,omitempty"`
	Headers         map[string]string `json:"headers,omitempty"`
	Body            string            `json:"body,omitempty"`
	ExpectStatus    []int             `json:"expect_status,omitempty"`
	ExpectText      string            `json:"expect_text,omitempty"`
	Extract         map[string]string `json:"extract,omitempty"`
}

// Manifest is module.json, schema 1.
type Manifest struct {
	Schema          int               `json:"schema"`
	Kind            string            `json:"kind"`
	ID              string            `json:"id"`
	Version         string            `json:"version"`
	Name            string            `json:"name"`
	Publisher       string            `json:"publisher"`
	Vendor          string            `json:"vendor,omitempty"`
	Category        string            `json:"category,omitempty"`
	Description     map[string]string `json:"description,omitempty"`
	BaseURL         string            `json:"base_url,omitempty"`
	Auth            *Auth             `json:"auth,omitempty"`
	Fields          []Field           `json:"fields"`
	ConfigFields    []Field           `json:"config_fields,omitempty"`
	NeedsPrivateKey bool              `json:"needs_private_key,omitempty"`
	Actions         map[string][]Step `json:"actions"`

	parsed map[string][]parsedStep
	raw    []byte
}

type parsedAuth struct {
	typ       string
	t         map[string]tmpl
	tokenHost string // oauth2: the fixed second host
}

// cond is a parsed when: a field or variable that must be set (neg: unset), or the outcome of an earlier step.
type cond struct {
	kind     string // "", "field", "ok", "failed"
	ns, name string
	neg      bool
	stepName string
}

type pathSeg struct {
	key    string
	selKey string
	selVal tmpl
	hasSel bool
}

type extractor struct {
	header string
	json   bool
	path   []pathSeg // empty: the whole document
}

type parsedStep struct {
	Step
	when       []cond
	foreachNS  string
	foreachKey string
	auth       *parsedAuth
	path       tmpl
	headers    map[string]tmpl
	body       tmpl
	extract    map[string]extractor
}

// invalid reports invalid module content; key is a message key msg.module.…
func invalid(key string, args ...any) error {
	return i18n.New("msg.module.invalid", i18n.New(key, args...))
}

// Text returns a text in the language lang, otherwise in the default language, otherwise English, otherwise in the first available language.
func Text(m map[string]string, lang string) string {
	for _, l := range []string{lang, string(i18n.Default), "en"} {
		if s := strings.TrimSpace(m[l]); s != "" {
			return s
		}
	}
	// Otherwise the first available language (alphabetical so the result is stable).
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if s := strings.TrimSpace(m[k]); s != "" {
			return s
		}
	}
	return ""
}

// Parse checks module.json strictly (unknown fields, names, paths, templates) and prepares the steps.
func Parse(raw []byte) (*Manifest, error) {
	if len(raw) > maxManifest {
		return nil, invalid("msg.module.manifest_too_large", maxManifest/1024)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return nil, invalid("msg.module.json", err)
	}
	if dec.More() {
		return nil, invalid("msg.module.json_trailing")
	}
	if err := m.validate(); err != nil {
		return nil, err
	}
	m.raw = append([]byte(nil), raw...)
	return &m, nil
}

// CategoryOrDefault returns the category, "other" if none is set.
func (m *Manifest) CategoryOrDefault() string {
	if m.Category == "" {
		return "other"
	}
	return m.Category
}

func (m *Manifest) validate() error {
	switch {
	case m.Schema != 1:
		return invalid("msg.module.schema", m.Schema)
	case m.Kind != KindTarget && m.Kind != KindDNS:
		return invalid("msg.module.kind", m.Kind)
	case !idRe.MatchString(m.ID):
		return invalid("msg.module.id", m.ID)
	case !semverRe.MatchString(m.Version):
		return invalid("msg.module.version", m.Version)
	case strings.TrimSpace(m.Name) == "" || len(m.Name) > 80:
		return invalid("msg.module.name")
	case strings.TrimSpace(m.Publisher) == "" || len(m.Publisher) > 80:
		return invalid("msg.module.publisher")
	case len(m.Vendor) > 80:
		return invalid("msg.module.vendor")
	case m.Category != "" && !slices.Contains(categories[m.Kind], m.Category):
		return invalid("msg.module.category", m.Category, strings.Join(categories[m.Kind], ", "))
	case m.Kind == KindDNS && (len(m.ConfigFields) > 0 || m.NeedsPrivateKey):
		return invalid("msg.module.target_only")
	}
	declared := map[string][]string{"cred": nil, "cfg": nil}
	seen := map[string]bool{}
	for ns, fields := range map[string][]Field{"cred": m.Fields, "cfg": m.ConfigFields} {
		for _, f := range fields {
			if !keyRe.MatchString(f.Key) || seen[f.Key] {
				return invalid("msg.module.field_key", f.Key)
			}
			if !slices.Contains(fieldTypes, f.Type) || Text(f.Label, "de") == "" {
				return invalid("msg.module.field_type", f.Key, f.Type)
			}
			if ns == "cfg" && f.Secret {
				return invalid("msg.module.field_secret", f.Key)
			}
			seen[f.Key] = true
			declared[ns] = append(declared[ns], f.Key)
		}
	}
	if len(seen) > 30 {
		return invalid("msg.module.too_many_fields")
	}
	if m.BaseURL != "" {
		u, err := url.Parse(m.BaseURL)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
			return invalid("msg.module.base_url_format", m.BaseURL)
		}
		if seen["base_url"] {
			return invalid("msg.module.base_url_twice")
		}
	} else if !seen["base_url"] {
		return invalid("msg.module.base_url_missing")
	}
	if f := m.field("insecure_skip_tls"); f != nil && f.Type != "checkbox" {
		return invalid("msg.module.insecure_checkbox")
	}
	var manifestAuth *parsedAuth
	if m.Auth != nil {
		var err error
		if manifestAuth, err = m.parseAuth(i18n.New("msg.module.part_auth"), m.Auth, declared); err != nil {
			return err
		}
	}

	allowedActions := map[string][]string{KindTarget: {"deploy"}, KindDNS: {"present", "cleanup"}}[m.Kind]
	if len(m.Actions[allowedActions[0]]) == 0 {
		return invalid("msg.module.action_missing", allowedActions[0])
	}
	m.parsed = map[string][]parsedStep{}
	vars := map[string]bool{} // from extract; cleanup sees the values from present
	for _, action := range allowedActions {
		steps, ok := m.Actions[action]
		if !ok {
			continue
		}
		if len(steps) > maxSteps {
			return invalid("msg.module.too_many_steps", action, maxSteps)
		}
		earlier := map[string]bool{} // step name → continue_on_error
		for i, st := range steps {
			ps, err := m.parseStep(action, i, st, declared, vars, earlier, manifestAuth)
			if err != nil {
				return err
			}
			for v := range st.Extract {
				vars[v] = true
			}
			earlier[st.Name] = earlier[st.Name] || st.ContinueOnError
			m.parsed[action] = append(m.parsed[action], ps)
		}
	}
	for a := range m.Actions {
		if !slices.Contains(allowedActions, a) {
			return invalid("msg.module.action_unknown", a, strings.Join(allowedActions, ", "))
		}
	}
	return nil
}

func (m *Manifest) field(key string) *Field {
	for _, list := range [][]Field{m.Fields, m.ConfigFields} {
		for i := range list {
			if list[i].Key == key {
				return &list[i]
			}
		}
	}
	return nil
}

// scope describes which placeholders a template may use.
type scope struct {
	declared   map[string][]string
	vars       map[string]bool
	foreach    bool
	namespaces []string // nil: all
}

func (m *Manifest) checker(part error, filters []string, sc scope) checkFunc {
	return func(ns, name, filter string, inEach bool) error {
		if filter != "" && !slices.Contains(filters, filter) {
			return i18n.New("msg.module.tpl_filter", part, filter, strings.Join(filters, ", "))
		}
		if filter == "pem" && (ns != "cert" || !slices.Contains(pemVars, name)) {
			return i18n.New("msg.module.tpl_filter_pem", part)
		}
		if sc.namespaces != nil && !slices.Contains(sc.namespaces, ns) {
			return i18n.New("msg.module.tpl_namespace", part, ns)
		}
		if ns == "item" {
			if name != "" || filter == "" || !(sc.foreach || inEach) {
				return i18n.New("msg.module.tpl_item", part)
			}
			return nil
		}
		if name == "" {
			return i18n.New("msg.module.tpl_name_missing", part, ns)
		}
		switch ns {
		case "cred", "cfg":
			if !slices.Contains(sc.declared[ns], name) {
				return i18n.New("msg.module.tpl_undeclared", part, ns, name)
			}
		case "var":
			if !sc.vars[name] {
				return i18n.New("msg.module.tpl_var", part, name)
			}
		case "rec":
			if m.Kind != KindDNS || !slices.Contains(recVars, name) {
				return i18n.New("msg.module.tpl_rec", part, name)
			}
			if name == "name" && !slices.Contains(sc.declared["cred"], "zone") && !slices.Contains(sc.declared["cred"], "zone_name") {
				return i18n.New("msg.module.tpl_rec_zone", part)
			}
		case "run":
			if !slices.Contains(runVars, name) {
				return i18n.New("msg.module.tpl_run", part, name, strings.Join(runVars, ", "))
			}
		case "cert":
			if m.Kind != KindTarget || !slices.Contains(certVars, name) {
				return i18n.New("msg.module.tpl_cert", part, name, strings.Join(certVars, ", "))
			}
			if (name == "key" || name == "fullchain_key") && !m.NeedsPrivateKey {
				return i18n.New("msg.module.tpl_cert_key", part)
			}
		default:
			return i18n.New("msg.module.tpl_namespace", part, ns)
		}
		return nil
	}
}

// parseAuth checks an auth block; its templates may only use declared fields.
func (m *Manifest) parseAuth(where error, a *Auth, declared map[string][]string) (*parsedAuth, error) {
	spec, ok := authFields[a.Type]
	if !ok {
		return nil, invalid("msg.module.auth_type", where, a.Type, strings.Join(authTypes, ", "))
	}
	set := a.fields()
	for _, k := range spec.required {
		if strings.TrimSpace(set[k]) == "" {
			return nil, invalid("msg.module.auth_field_missing", where, a.Type, k)
		}
	}
	for k := range set {
		if !slices.Contains(spec.required, k) && !slices.Contains(spec.optional, k) {
			return nil, invalid("msg.module.auth_field_unknown", where, a.Type, k)
		}
	}
	pa := &parsedAuth{typ: a.Type, t: map[string]tmpl{}}
	sc := scope{declared: declared, namespaces: []string{"cred", "cfg"}}
	for k, v := range set {
		filters := []string{"raw"}
		if k == "token_url" {
			rest, ok := strings.CutPrefix(v, "https://")
			host, path, _ := strings.Cut(rest, "/")
			u, err := url.Parse("https://" + host)
			if !ok || host == "" || strings.ContainsAny(host, "{}@") || err != nil || u.Host != host ||
				strings.ContainsAny(v, "#\\ \t\r\n") || strings.Contains(path, "..") {
				return nil, invalid("msg.module.auth_token_url", where, v)
			}
			pa.tokenHost = host
			filters = []string{"url", "urlpath", "form"}
		}
		t, err := parseTemplate(v, m.checker(i18n.New("msg.module.part_auth_field", k), filters, sc))
		if err != nil {
			return nil, invalid("msg.module.detail", where, err)
		}
		pa.t[k] = t
	}
	return pa, nil
}

// parseConds parses when: up to three conditions joined by &&, each cfg.x, cred.x, var.x or rec.x (with !
// for "not set"), ok:step or failed:step.
func (m *Manifest) parseConds(s string, sc scope, earlier map[string]bool) ([]cond, bool) {
	if s == "" {
		return nil, true
	}
	parts := strings.Split(s, "&&")
	if len(parts) > 3 {
		return nil, false
	}
	var out []cond
	for _, p := range parts {
		c, ok := m.parseCond(strings.TrimSpace(p), sc, earlier)
		if !ok {
			return nil, false
		}
		out = append(out, c)
	}
	return out, true
}

func (m *Manifest) parseCond(s string, sc scope, earlier map[string]bool) (cond, bool) {
	c := cond{}
	if kind, name, ok := strings.Cut(s, ":"); ok {
		coe, known := earlier[name]
		if (kind != "ok" && kind != "failed") || !known || (kind == "failed" && !coe) {
			return c, false
		}
		c.kind, c.stepName = kind, name
		return c, true
	}
	ref, neg := strings.CutPrefix(s, "!")
	ns, name, ok := strings.Cut(ref, ".")
	switch {
	case !ok:
		return c, false
	case ns == "cred" || ns == "cfg":
		ok = slices.Contains(sc.declared[ns], name)
	case ns == "var":
		ok = sc.vars[name]
	case ns == "rec":
		ok = m.Kind == KindDNS && slices.Contains(recVars, name)
	default:
		ok = false
	}
	c.kind, c.ns, c.name, c.neg = "field", ns, name, neg
	return c, ok
}

// parseExtract parses json:path (path may be empty, segments a.b.0 or list[key=template]) or header:Name.
func (m *Manifest) parseExtract(src string, sc scope) (extractor, error) {
	kind, path, ok := strings.Cut(src, ":")
	if !ok || len(path) > 200 {
		return extractor{}, errExtractForm
	}
	switch kind {
	case "header":
		if !headerRe.MatchString(path) {
			return extractor{}, errExtractHeader
		}
		return extractor{header: path}, nil
	case "json":
	default:
		return extractor{}, errExtractForm
	}
	ex := extractor{json: true}
	if path == "" {
		return ex, nil
	}
	// Split at dots outside of [...] so selector values may contain dots (FQDNs).
	var parts []string
	depth, start := 0, 0
	for i, r := range path {
		switch r {
		case '[':
			depth++
		case ']':
			depth--
		case '.':
			if depth == 0 {
				parts = append(parts, path[start:i])
				start = i + 1
			}
		}
		if depth < 0 || depth > 1 {
			return extractor{}, errExtractForm
		}
	}
	parts = append(parts, path[start:])
	for _, p := range parts {
		mm := pathSegRe.FindStringSubmatch(p)
		if mm == nil || (mm[1] == "" && mm[2] == "") {
			return extractor{}, errExtractForm
		}
		seg := pathSeg{key: mm[1]}
		if mm[2] != "" {
			t, err := parseTemplate(mm[3], m.checker(i18n.New("msg.module.part_extract"), []string{"raw"}, sc))
			if err != nil {
				return extractor{}, err
			}
			seg.selKey, seg.selVal, seg.hasSel = mm[2], t, true
		}
		ex.path = append(ex.path, seg)
	}
	return ex, nil
}

var (
	errExtractForm   = i18n.New("msg.module.extract_form")
	errExtractHeader = i18n.New("msg.module.extract_header")
)

func (m *Manifest) parseStep(action string, i int, st Step, declared map[string][]string, vars map[string]bool, earlier map[string]bool, manifestAuth *parsedAuth) (parsedStep, error) {
	where := i18n.New("msg.module.step_where", action, i+1, st.Name)
	if strings.TrimSpace(st.Name) == "" || len(st.Name) > 60 || strings.Contains(st.Name, ":") {
		return parsedStep{}, invalid("msg.module.step_name", where)
	}
	if !slices.Contains(methods, st.Method) {
		return parsedStep{}, invalid("msg.module.step_method", where, st.Method, strings.Join(methods, ", "))
	}
	// Placeholders may contain spaces (fallbacks); the literal parts must not.
	litPath := placeholderRe.ReplaceAllString(st.Path, "x")
	if !strings.HasPrefix(st.Path, "/") || strings.Contains(litPath, "//") || strings.Contains(litPath, "..") ||
		strings.ContainsAny(litPath, "\\#@ \t\r\n") || len(st.Path) > 2048 {
		return parsedStep{}, invalid("msg.module.step_path", where, st.Path)
	}
	if len(st.Body) > maxBody {
		return parsedStep{}, invalid("msg.module.step_body_size", where)
	}
	if st.Body != "" && (st.Method == "GET" || st.Method == "DELETE") {
		return parsedStep{}, invalid("msg.module.step_body_missing", where, st.Method)
	}
	for _, s := range st.ExpectStatus {
		if s < 100 || s > 599 {
			return parsedStep{}, invalid("msg.module.step_expect_status", where, s)
		}
	}
	if len(st.ExpectText) > 200 {
		return parsedStep{}, invalid("msg.module.step_expect_text", where)
	}
	sc := scope{declared: declared, vars: vars}
	ps := parsedStep{Step: st, headers: map[string]tmpl{}, extract: map[string]extractor{}, auth: manifestAuth}

	var ok bool
	if ps.when, ok = m.parseConds(st.When, sc, earlier); !ok {
		return ps, invalid("msg.module.step_when", where, st.When)
	}
	if st.Foreach != "" {
		ns, name, _ := strings.Cut(st.Foreach, ".")
		if (ns != "cred" && ns != "cfg") || !slices.Contains(declared[ns], name) {
			return ps, invalid("msg.module.step_foreach", where, st.Foreach)
		}
		ps.foreachNS, ps.foreachKey = ns, name
		sc.foreach = true
	}
	if st.Auth != nil {
		a, err := m.parseAuth(where, st.Auth, declared)
		if err != nil {
			return ps, err
		}
		ps.auth = a
	}
	for v, src := range st.Extract {
		if !keyRe.MatchString(v) {
			return ps, invalid("msg.module.step_extract_name", where, v)
		}
		ex, err := m.parseExtract(src, sc)
		if err != nil {
			return ps, invalid("msg.module.step_extract", where, src, err)
		}
		ps.extract[v] = ex
	}
	var err error
	if ps.path, err = parseTemplate(st.Path, m.checker(i18n.New("msg.module.part_path"), []string{"url", "urlpath", "form"}, sc)); err != nil {
		return ps, invalid("msg.module.detail", where, err)
	}
	for k, v := range st.Headers {
		if !headerRe.MatchString(k) || slices.Contains(forbiddenHeaders, strings.ToLower(k)) || len(v) > 4096 {
			return ps, invalid("msg.module.step_header_forbidden", where, k)
		}
		if ps.headers[k], err = parseTemplate(v, m.checker(i18n.New("msg.module.part_header", k), []string{"raw", "b64", "url", "form", "range"}, sc)); err != nil {
			return ps, invalid("msg.module.detail", where, err)
		}
	}
	if len(st.Headers) > 20 {
		return ps, invalid("msg.module.step_too_many_headers", where)
	}
	if ps.body, err = parseTemplate(st.Body, m.checker(i18n.New("msg.module.part_body"), []string{"json", "jsonpart", "b64", "url", "form", "xml", "txtlist", "pem"}, sc)); err != nil {
		return ps, invalid("msg.module.detail", where, err)
	}
	return ps, nil
}

// Raw returns module.json exactly as it was parsed (e.g. to hand an approved module to a site-relay agent).
func (m *Manifest) Raw() []byte { return m.raw }

// Hosts lists the fixed hosts a module talks to: the host of base_url and the token hosts of oauth2 auth.
// Without base_url the module uses the address from the field base_url of the target or provider.
func (m *Manifest) Hosts() []string {
	var out []string
	add := func(raw string) {
		rest, ok := strings.CutPrefix(raw, "https://")
		if !ok {
			return
		}
		host, _, _ := strings.Cut(rest, "/")
		if host != "" && !strings.Contains(host, "{{") && !slices.Contains(out, host) {
			out = append(out, host)
		}
	}
	add(m.BaseURL)
	auths := []*Auth{m.Auth}
	for _, steps := range m.Actions {
		for _, s := range steps {
			auths = append(auths, s.Auth)
		}
	}
	for _, a := range auths {
		if a != nil && a.Type == "oauth2_client_credentials" {
			add(a.TokenURL)
		}
	}
	return out
}
