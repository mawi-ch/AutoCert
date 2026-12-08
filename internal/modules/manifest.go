// Package modules lädt deklarative Erweiterungen (Zielsysteme und DNS-01-Provider) aus einem signierbaren
// module.json: Formularfelder plus eine feste Folge von HTTPS-Aufrufen gegen genau einen Host. Module enthalten
// keinen Code; erlaubt sind nur Platzhalter {{ns.name|filter}} mit vorab deklarierten Namen.
package modules

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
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

func invalid(format string, args ...any) error {
	return i18n.New("msg.module.invalid", fmt.Sprintf(format, args...))
}

// Text liefert einen Text in der Sprache lang, sonst Deutsch, sonst Englisch.
func Text(m map[string]string, lang string) string {
	for _, l := range []string{lang, "de", "en"} {
		if s := strings.TrimSpace(m[l]); s != "" {
			return s
		}
	}
	return ""
}

// Parse prüft module.json streng (unbekannte Felder, Namen, Pfade, Vorlagen) und bereitet die Schritte vor.
func Parse(raw []byte) (*Manifest, error) {
	if len(raw) > maxManifest {
		return nil, invalid("module.json größer als %d KB", maxManifest/1024)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return nil, invalid("JSON: %v", err)
	}
	if dec.More() {
		return nil, invalid("JSON: Daten nach dem Objekt")
	}
	if err := m.validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

func (m *Manifest) validate() error {
	switch {
	case m.Schema != 1:
		return invalid("schema %d nicht unterstützt (erwartet 1)", m.Schema)
	case m.Kind != KindTarget && m.Kind != KindDNS:
		return invalid("kind %q (erlaubt: target, dns)", m.Kind)
	case !idRe.MatchString(m.ID):
		return invalid("id %q (Form: herausgeber.modul, Kleinbuchstaben, Ziffern, Bindestrich)", m.ID)
	case !semverRe.MatchString(m.Version):
		return invalid("version %q (Form: 1.2.3)", m.Version)
	case strings.TrimSpace(m.Name) == "" || len(m.Name) > 80:
		return invalid("name fehlt oder länger als 80 Zeichen")
	case strings.TrimSpace(m.Publisher) == "" || len(m.Publisher) > 80:
		return invalid("publisher fehlt oder länger als 80 Zeichen")
	case m.Kind == KindDNS && (len(m.ConfigFields) > 0 || m.NeedsPrivateKey):
		return invalid("config_fields und needs_private_key gibt es nur bei kind=target")
	}
	declared := map[string][]string{"cred": nil, "cfg": nil}
	seen := map[string]bool{}
	for ns, fields := range map[string][]Field{"cred": m.Fields, "cfg": m.ConfigFields} {
		for _, f := range fields {
			if !keyRe.MatchString(f.Key) || seen[f.Key] {
				return invalid("Feld %q: ungültiger oder doppelter Schlüssel", f.Key)
			}
			if !slices.Contains(fieldTypes, f.Type) || Text(f.Label, "de") == "" {
				return invalid("Feld %q: Typ %q oder Bezeichnung fehlt", f.Key, f.Type)
			}
			if ns == "cfg" && f.Secret {
				return invalid("Feld %q: geheime Werte gehören in fields, nicht in config_fields", f.Key)
			}
			seen[f.Key] = true
			declared[ns] = append(declared[ns], f.Key)
		}
	}
	if len(seen) > 30 {
		return invalid("höchstens 30 Felder")
	}
	if m.BaseURL != "" {
		u, err := url.Parse(m.BaseURL)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
			return invalid("base_url %q muss https://host[:port] sein", m.BaseURL)
		}
		if seen["base_url"] {
			return invalid("base_url ist fest vorgegeben und zugleich als Feld deklariert")
		}
	} else if !seen["base_url"] {
		return invalid("base_url fehlt: fest im Modul oder als Feld base_url")
	}
	if f := m.field("insecure_skip_tls"); f != nil && f.Type != "checkbox" {
		return invalid("Feld insecure_skip_tls muss eine Checkbox sein")
	}

	allowedActions := map[string][]string{KindTarget: {"deploy"}, KindDNS: {"present", "cleanup"}}[m.Kind]
	if len(m.Actions[allowedActions[0]]) == 0 {
		return invalid("Aktion %q fehlt", allowedActions[0])
	}
	m.parsed = map[string][]parsedStep{}
	vars := map[string]bool{} // aus extract; cleanup sieht die Werte aus present
	for _, action := range allowedActions {
		steps, ok := m.Actions[action]
		if !ok {
			continue
		}
		if len(steps) > maxSteps {
			return invalid("Aktion %s: höchstens %d Schritte", action, maxSteps)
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
			return invalid("unbekannte Aktion %q (erlaubt: %s)", a, strings.Join(allowedActions, ", "))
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
	where := fmt.Sprintf("Aktion %s, Schritt %d (%s)", action, i+1, st.Name)
	if strings.TrimSpace(st.Name) == "" || len(st.Name) > 60 {
		return parsedStep{}, invalid("%s: name fehlt oder zu lang", where)
	}
	if !slices.Contains(methods, st.Method) {
		return parsedStep{}, invalid("%s: Methode %q (erlaubt: %s)", where, st.Method, strings.Join(methods, ", "))
	}
	if !strings.HasPrefix(st.Path, "/") || strings.Contains(st.Path, "//") || strings.Contains(st.Path, "..") ||
		strings.ContainsAny(st.Path, "\\#@ \t\r\n") || len(st.Path) > 2048 {
		return parsedStep{}, invalid("%s: Pfad %q muss mit / beginnen, ohne //, .., Schema oder Host", where, st.Path)
	}
	if len(st.Body) > maxBody {
		return parsedStep{}, invalid("%s: Body größer als 64 KB", where)
	}
	if st.Body != "" && (st.Method == "GET" || st.Method == "DELETE") {
		return parsedStep{}, invalid("%s: %s ohne Body", where, st.Method)
	}
	for _, s := range st.ExpectStatus {
		if s < 100 || s > 599 {
			return parsedStep{}, invalid("%s: expect_status %d", where, s)
		}
	}
	if len(st.ExpectText) > 200 {
		return parsedStep{}, invalid("%s: expect_text länger als 200 Zeichen", where)
	}
	for v, src := range st.Extract {
		if !keyRe.MatchString(v) {
			return parsedStep{}, invalid("%s: extract-Name %q", where, v)
		}
		kind, path, ok := strings.Cut(src, ":")
		if !ok || (kind != "json" && kind != "header") || path == "" || len(path) > 200 {
			return parsedStep{}, invalid("%s: extract %q (Form json:a.b.0 oder header:Name)", where, src)
		}
		if kind == "header" && !headerRe.MatchString(path) {
			return parsedStep{}, invalid("%s: extract-Header %q", where, path)
		}
	}
	check := func(part string, allowed []string) func(ns, name, filter string) error {
		return func(ns, name, filter string) error {
			if !slices.Contains(allowed, filter) {
				return fmt.Errorf("%s: Filter %q hier nicht erlaubt (erlaubt: %s)", part, filter, strings.Join(allowed, ", "))
			}
			if filter == "pem" && (ns != "cert" || !slices.Contains(pemVars, name)) {
				return fmt.Errorf("%s: Filter pem nur für {{cert.pem}}, {{cert.chain}}, {{cert.fullchain}}, {{cert.key}}", part)
			}
			switch ns {
			case "cred", "cfg":
				if !slices.Contains(declared[ns], name) {
					return fmt.Errorf("%s: {{%s.%s}} ist kein deklariertes Feld", part, ns, name)
				}
			case "var":
				if !vars[name] {
					return fmt.Errorf("%s: {{var.%s}} wird in keinem vorherigen Schritt extrahiert", part, name)
				}
			case "rec":
				if m.Kind != KindDNS || !slices.Contains(recVars, name) {
					return fmt.Errorf("%s: {{rec.%s}} gibt es nur bei DNS-Modulen (fqdn, name, value, values)", part, name)
				}
				if name == "name" && !slices.Contains(declared["cred"], "zone") {
					return fmt.Errorf("%s: {{rec.name}} braucht ein Feld zone", part)
				}
			case "cert":
				if m.Kind != KindTarget || !slices.Contains(certVars, name) {
					return fmt.Errorf("%s: {{cert.%s}} gibt es nur bei Zielsystem-Modulen (%s)", part, name, strings.Join(certVars, ", "))
				}
				if name == "key" && !m.NeedsPrivateKey {
					return fmt.Errorf("%s: {{cert.key}} braucht needs_private_key: true", part)
				}
			default:
				return fmt.Errorf("%s: unbekannter Bereich %q (erlaubt: cred, cfg, var, rec, cert)", part, ns)
			}
			return nil
		}
	}
	ps := parsedStep{Step: st, headers: map[string]tmpl{}}
	var err error
	if ps.path, err = parseTemplate(st.Path, check("Pfad", []string{"url"})); err != nil {
		return ps, invalid("%s: %v", where, err)
	}
	for k, v := range st.Headers {
		if !headerRe.MatchString(k) || slices.Contains(forbiddenHeaders, strings.ToLower(k)) || len(v) > 4096 {
			return ps, invalid("%s: Header %q nicht erlaubt", where, k)
		}
		if ps.headers[k], err = parseTemplate(v, check("Header "+k, []string{"raw", "b64", "url"})); err != nil {
			return ps, invalid("%s: %v", where, err)
		}
	}
	if len(st.Headers) > 20 {
		return ps, invalid("%s: höchstens 20 Header", where)
	}
	if ps.body, err = parseTemplate(st.Body, check("Body", []string{"json", "b64", "url", "txtlist", "pem"})); err != nil {
		return ps, invalid("%s: %v", where, err)
	}
	return ps, nil
}
