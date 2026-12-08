package modules

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	stepTimeout  = 30 * time.Second
	totalTimeout = 2 * time.Minute
	maxResponse  = 1 << 20
)

// Run führt die Schritte einer Aktion aus. vars enthält cred/cfg/rec/cert und optional var (z. B. Werte aus
// present für cleanup); zurück kommen alle extrahierten Werte. Fehlertexte enthalten keine geheimen Werte.
func (m *Manifest) Run(ctx context.Context, action string, vars Vars) (map[string]string, error) {
	steps := m.parsed[action]
	if vars["var"] == nil {
		vars["var"] = map[string]string{}
	}
	extracted := vars["var"]
	if len(steps) == 0 {
		return extracted, nil
	}
	base := m.BaseURL
	if base == "" {
		base = vars["cfg"]["base_url"]
		if base == "" {
			base = vars["cred"]["base_url"]
		}
	}
	bu, err := url.Parse(strings.TrimRight(strings.TrimSpace(base), "/"))
	if err != nil || bu.Scheme != "https" || bu.Host == "" || bu.User != nil || bu.RawQuery != "" {
		return nil, fmt.Errorf("Modul %s: base_url %q muss https://host[:port] sein", m.ID, base)
	}
	insecure := vars["cfg"]["insecure_skip_tls"] == "true" || vars["cred"]["insecure_skip_tls"] == "true"
	client := &http.Client{
		Timeout: stepTimeout,
		Transport: &http.Transport{
			Proxy:           http.ProxyFromEnvironment,
			TLSClientConfig: &tls.Config{InsecureSkipVerify: insecure, MinVersion: tls.VersionTLS12}, // #nosec G402 -- nur wenn das Modul das Feld deklariert und der Admin es setzt
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 || req.URL.Scheme != "https" || req.URL.Host != bu.Host {
				return fmt.Errorf("Weiterleitung auf %s nicht erlaubt (nur gleicher Host)", req.URL.Redacted())
			}
			return nil
		},
	}
	ctx, cancel := context.WithTimeout(ctx, totalTimeout)
	defer cancel()
	for _, st := range steps {
		if err := m.runStep(ctx, client, bu, st, vars); err != nil {
			return nil, errors.New(secretsOf(m, vars).Replace(fmt.Sprintf("Modul %s, Schritt %q: %v", m.ID, st.Name, err)))
		}
	}
	return extracted, nil
}

func (m *Manifest) runStep(ctx context.Context, client *http.Client, base *url.URL, st parsedStep, vars Vars) error {
	path, err := st.path.render(vars)
	if err != nil {
		return err
	}
	u, err := url.Parse(base.String() + path)
	if err != nil || u.Host != base.Host || u.Scheme != "https" {
		return fmt.Errorf("Pfad %q ergibt keine Adresse auf %s", st.Path, base.Host)
	}
	body, err := st.body.render(vars)
	if err != nil {
		return err
	}
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, st.Method, u.String(), rd)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "AutoCert-Module/1")
	if t := strings.TrimSpace(body); strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[") {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, t := range st.headers {
		v, err := t.render(vars)
		if err != nil {
			return err
		}
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	ok := resp.StatusCode >= 200 && resp.StatusCode < 300
	if len(st.ExpectStatus) > 0 {
		ok = slices.Contains(st.ExpectStatus, resp.StatusCode)
	}
	if !ok || !strings.Contains(string(data), st.ExpectText) {
		snippet := strings.TrimSpace(string(data))
		if len(snippet) > 300 {
			snippet = snippet[:300] + "…"
		}
		return fmt.Errorf("HTTP %d %s %s: %s", resp.StatusCode, st.Method, st.Path, snippet)
	}
	var doc any
	for name, src := range st.Extract {
		kind, p, _ := strings.Cut(src, ":")
		var val string
		if kind == "header" {
			val = resp.Header.Get(p)
		} else {
			if doc == nil {
				if err := json.Unmarshal(data, &doc); err != nil {
					return fmt.Errorf("Antwort ist kein JSON (%s)", src)
				}
			}
			val = jsonPath(doc, p)
		}
		if val == "" {
			return fmt.Errorf("%s nicht in der Antwort gefunden", src)
		}
		vars["var"][name] = val
	}
	return nil
}

// jsonPath liest a.b.0.c aus einem dekodierten JSON-Dokument; leer, wenn nicht vorhanden.
func jsonPath(doc any, path string) string {
	cur := doc
	for _, part := range strings.Split(path, ".") {
		switch v := cur.(type) {
		case map[string]any:
			cur = v[part]
		case []any:
			i, err := strconv.Atoi(part)
			if err != nil || i < 0 || i >= len(v) {
				return ""
			}
			cur = v[i]
		default:
			return ""
		}
	}
	switch v := cur.(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(v)
	}
	return ""
}

// secretsOf maskiert geheime Felder, den privaten Schlüssel und extrahierte Werte (oft Tokens) in Fehlertexten.
func secretsOf(m *Manifest, vars Vars) *strings.Replacer {
	var pairs []string
	add := func(s string) {
		if len(s) >= 4 {
			pairs = append(pairs, s, "***")
		}
	}
	for _, f := range m.Fields {
		if f.Secret {
			add(vars["cred"][f.Key])
		}
	}
	add(vars["cert"]["key"])
	for _, v := range vars["var"] {
		add(v)
	}
	return strings.NewReplacer(pairs...)
}

// Values wandelt ein JSON-Objekt (Formularwerte) in Zeichenketten: Zahlen und Booleans wie in JSON.
func Values(raw []byte) (map[string]string, error) {
	out := map[string]string{}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return out, nil
	}
	var in map[string]any
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, err
	}
	for k, v := range in {
		switch x := v.(type) {
		case string:
			out[k] = x
		case bool:
			out[k] = strconv.FormatBool(x)
		case float64:
			out[k] = strconv.FormatFloat(x, 'f', -1, 64)
		case nil:
		default:
			return nil, fmt.Errorf("Feld %s: nur Text, Zahl oder Ja/Nein", k)
		}
	}
	return out, nil
}

// CheckRequired meldet das erste fehlende Pflichtfeld.
func (m *Manifest) CheckRequired(cred, cfg map[string]string) error {
	for _, f := range m.Fields {
		if f.Required && strings.TrimSpace(cred[f.Key]) == "" {
			return fmt.Errorf("Modul %s: Feld %s fehlt", m.ID, f.Key)
		}
	}
	for _, f := range m.ConfigFields {
		if f.Required && strings.TrimSpace(cfg[f.Key]) == "" {
			return fmt.Errorf("Modul %s: Feld %s fehlt", m.ID, f.Key)
		}
	}
	return nil
}

// StepInfo beschreibt einen Schritt für die Prüfung vor der Aktivierung (Header nur mit Namen).
type StepInfo struct {
	Action  string   `json:"action"`
	Name    string   `json:"name"`
	Method  string   `json:"method"`
	Path    string   `json:"path"`
	Headers []string `json:"headers,omitempty"`
	HasBody bool     `json:"has_body"`
	Uses    []string `json:"uses"`
}

// Steps listet alle Schritte in Ausführungsreihenfolge samt verwendeter Platzhalter.
func (m *Manifest) Steps() []StepInfo {
	var out []StepInfo
	for _, action := range []string{"deploy", "present", "cleanup"} {
		for _, st := range m.parsed[action] {
			si := StepInfo{Action: action, Name: st.Name, Method: st.Method, Path: st.Path, HasBody: st.Body != ""}
			uses := map[string]bool{}
			parts := []tmpl{st.path, st.body}
			for k, t := range st.headers {
				si.Headers = append(si.Headers, k)
				parts = append(parts, t)
			}
			for _, t := range parts {
				for _, s := range t {
					if s.ns != "" {
						uses[s.ns+"."+s.name] = true
					}
				}
			}
			for u := range uses {
				si.Uses = append(si.Uses, u)
			}
			slices.Sort(si.Headers)
			slices.Sort(si.Uses)
			out = append(out, si)
		}
	}
	return out
}
