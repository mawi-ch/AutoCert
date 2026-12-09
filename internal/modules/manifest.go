// Package modules lädt deklarative Erweiterungen (Zielsysteme und DNS-01-Provider) aus einem signierbaren
// module.json: Formularfelder plus eine feste Folge von HTTPS-Aufrufen gegen genau einen Host. Module enthalten
// keinen Code; erlaubt sind nur Platzhalter {{ns.name|filter}} mit vorab deklarierten Namen.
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
	maxBody     = 64 * 1024
	maxManifest = 256 * 1024
)

var (
	idRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,40}\.[a-z0-9][a-z0-9-]{1,40}$`)
	semverRe = regexp.MustCompile(`^\d{1,4}\.\d{1,4}\.\d{1,4}$`)
	keyRe    = regexp.MustCompile(`^[a-z][a-z0-9_]{0,40}$`)
	headerRe = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	// Kopfzeilen, die der HTTP-Client selbst setzt oder die die Verbindung beeinflussen.
	forbiddenHeaders = []string{"host", "content-length", "transfer-encoding", "connection", "upgrade", "te", "trailer", "proxy-authorization"}
	methods          = []string{"GET", "POST", "PUT", "PATCH", "DELETE"}
	certVars         = []string{"pem", "chain", "fullchain", "key", "name", "cn", "serial", "sha256", "sha1"}
	recVars          = []string{"fqdn", "name", "value", "values"}
	pemVars          = []string{"pem", "chain", "fullchain", "key"}
	fieldTypes       = []string{"", "text", "textarea", "number", "checkbox"}
)

// Field ist ein Formularfeld; Label und Hint je Sprache (de/en).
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

// Step ist ein HTTPS-Aufruf. Path, Header-Werte und Body sind Vorlagen.
type Step struct {
	Name         string            `json:"name"`
	Method       string            `json:"method"`
	Path         string            `json:"path"`
	Headers      map[string]string `json:"headers,omitempty"`
	Body         string            `json:"body,omitempty"`
	ExpectStatus []int             `json:"expect_status,omitempty"`
	ExpectText   string            `json:"expect_text,omitempty"`
	Extract      map[string]string `json:"extract,omitempty"`
}

// Manifest ist module.json, Schema 1.
type Manifest struct {
	Schema          int               `json:"schema"`
	Kind            string            `json:"kind"`
	ID              string            `json:"id"`
	Version         string            `json:"version"`
	Name            string            `json:"name"`
	Publisher       string            `json:"publisher"`
	Description     map[string]string `json:"description,omitempty"`
	BaseURL         string            `json:"base_url,omitempty"`
	Fields          []Field           `json:"fields"`
	ConfigFields    []Field           `json:"config_fields,omitempty"`
	NeedsPrivateKey bool              `json:"needs_private_key,omitempty"`
	Actions         map[string][]Step `json:"actions"`

	parsed map[string][]parsedStep
}

type parsedStep struct {
	Step
	path    tmpl
	headers map[string]tmpl
	body    tmpl
}

// invalid meldet einen ungültigen Modulinhalt; key ist ein Meldungsschlüssel msg.module.…
func invalid(key string, args ...any) error {
	return i18n.New("msg.module.invalid", i18n.New(key, args...))
}

// Text liefert einen Text in der Sprache lang, sonst in der Standardsprache, sonst Englisch, sonst in der ersten vorhandenen Sprache.
func Text(m map[string]string, lang string) string {
	for _, l := range []string{lang, string(i18n.Default), "en"} {
		if s := strings.TrimSpace(m[l]); s != "" {
			return s
		}
	}
	// Sonst die erste vorhandene Sprache (alphabetisch, damit das Ergebnis stabil ist).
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

// Parse prüft module.json streng (unbekannte Felder, Namen, Pfade, Vorlagen) und bereitet die Schritte vor.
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
	return &m, nil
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

	allowedActions := map[string][]string{KindTarget: {"deploy"}, KindDNS: {"present", "cleanup"}}[m.Kind]
	if len(m.Actions[allowedActions[0]]) == 0 {
		return invalid("msg.module.action_missing", allowedActions[0])
	}
	m.parsed = map[string][]parsedStep{}
	vars := map[string]bool{} // aus extract; cleanup sieht die Werte aus present
	for _, action := range allowedActions {
		steps, ok := m.Actions[action]
		if !ok {
			continue
		}
		if len(steps) > maxSteps {
			return invalid("msg.module.too_many_steps", action, maxSteps)
		}
		for i, st := range steps {
			ps, err := m.parseStep(action, i, st, declared, vars)
			if err != nil {
				return err
			}
			for v := range st.Extract {
				vars[v] = true
			}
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

func (m *Manifest) parseStep(action string, i int, st Step, declared map[string][]string, vars map[string]bool) (parsedStep, error) {
	where := i18n.New("msg.module.step_where", action, i+1, st.Name)
	if strings.TrimSpace(st.Name) == "" || len(st.Name) > 60 {
		return parsedStep{}, invalid("msg.module.step_name", where)
	}
	if !slices.Contains(methods, st.Method) {
		return parsedStep{}, invalid("msg.module.step_method", where, st.Method, strings.Join(methods, ", "))
	}
	if !strings.HasPrefix(st.Path, "/") || strings.Contains(st.Path, "//") || strings.Contains(st.Path, "..") ||
		strings.ContainsAny(st.Path, "\\#@ \t\r\n") || len(st.Path) > 2048 {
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
	for v, src := range st.Extract {
		if !keyRe.MatchString(v) {
			return parsedStep{}, invalid("msg.module.step_extract_name", where, v)
		}
		kind, path, ok := strings.Cut(src, ":")
		if !ok || (kind != "json" && kind != "header") || path == "" || len(path) > 200 {
			return parsedStep{}, invalid("msg.module.step_extract_form", where, src)
		}
		if kind == "header" && !headerRe.MatchString(path) {
			return parsedStep{}, invalid("msg.module.step_extract_header", where, path)
		}
	}
	check := func(part error, allowed []string) func(ns, name, filter string) error {
		return func(ns, name, filter string) error {
			if !slices.Contains(allowed, filter) {
				return i18n.New("msg.module.tpl_filter", part, filter, strings.Join(allowed, ", "))
			}
			if filter == "pem" && (ns != "cert" || !slices.Contains(pemVars, name)) {
				return i18n.New("msg.module.tpl_filter_pem", part)
			}
			switch ns {
			case "cred", "cfg":
				if !slices.Contains(declared[ns], name) {
					return i18n.New("msg.module.tpl_undeclared", part, ns, name)
				}
			case "var":
				if !vars[name] {
					return i18n.New("msg.module.tpl_var", part, name)
				}
			case "rec":
				if m.Kind != KindDNS || !slices.Contains(recVars, name) {
					return i18n.New("msg.module.tpl_rec", part, name)
				}
				if name == "name" && !slices.Contains(declared["cred"], "zone") {
					return i18n.New("msg.module.tpl_rec_zone", part)
				}
			case "cert":
				if m.Kind != KindTarget || !slices.Contains(certVars, name) {
					return i18n.New("msg.module.tpl_cert", part, name, strings.Join(certVars, ", "))
				}
				if name == "key" && !m.NeedsPrivateKey {
					return i18n.New("msg.module.tpl_cert_key", part)
				}
			default:
				return i18n.New("msg.module.tpl_namespace", part, ns)
			}
			return nil
		}
	}
	ps := parsedStep{Step: st, headers: map[string]tmpl{}}
	var err error
	if ps.path, err = parseTemplate(st.Path, check(i18n.New("msg.module.part_path"), []string{"url"})); err != nil {
		return ps, invalid("msg.module.detail", where, err)
	}
	for k, v := range st.Headers {
		if !headerRe.MatchString(k) || slices.Contains(forbiddenHeaders, strings.ToLower(k)) || len(v) > 4096 {
			return ps, invalid("msg.module.step_header_forbidden", where, k)
		}
		if ps.headers[k], err = parseTemplate(v, check(i18n.New("msg.module.part_header", k), []string{"raw", "b64", "url"})); err != nil {
			return ps, invalid("msg.module.detail", where, err)
		}
	}
	if len(st.Headers) > 20 {
		return ps, invalid("msg.module.step_too_many_headers", where)
	}
	if ps.body, err = parseTemplate(st.Body, check(i18n.New("msg.module.part_body"), []string{"json", "b64", "url", "txtlist", "pem"})); err != nil {
		return ps, invalid("msg.module.detail", where, err)
	}
	return ps, nil
}
