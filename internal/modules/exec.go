package modules

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/i18n"
	"github.com/mawi-ch/AutoCert/internal/netguard"
)

const (
	stepTimeout  = 30 * time.Second
	totalTimeout = 2 * time.Minute
	maxResponse  = 1 << 20
)

// runState holds what one Run shares between its steps.
type runState struct {
	client      *http.Client
	tokenClient *http.Client
	base        *url.URL
	tokens      map[string]string // oauth2 tokens per token URL and client
	now         time.Time
}

// Run executes the steps of an action. vars contains cred/cfg/rec/cert and optionally var (e.g. values from
// present for cleanup); all extracted values are returned. Error texts contain no secret values.
func (m *Manifest) Run(ctx context.Context, action string, vars Vars) (map[string]string, error) {
	steps := m.parsed[action]
	if vars["var"] == nil {
		vars["var"] = map[string]string{}
	}
	extracted := vars["var"]
	m.applyDefaults(vars)
	t := now().UTC()
	if fixed, ok := ctx.Value(clockKey{}).(time.Time); ok {
		t = fixed.UTC()
	}
	vars["run"] = map[string]string{"timestamp": t.Format("20060102_150405"), "timestamp_compact": t.Format("20060102150405"),
		"date": t.Format("2006-01-02"), "unix": strconv.FormatInt(t.Unix(), 10)}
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
		safeBase := base
		if bu != nil {
			safeBase = bu.Redacted()
		}
		return nil, i18n.New("msg.module.exec_base_url", m.ID, safeBase)
	}
	insecure := m.field("insecure_skip_tls") != nil && (vars["cfg"]["insecure_skip_tls"] == "true" || vars["cred"]["insecure_skip_tls"] == "true")
	transport := &http.Transport{
		Proxy:           netguard.Proxy(netguard.Options{BlockLoopback: true}),
		DialContext:     netguard.Dialer(15*time.Second, netguard.Options{BlockLoopback: true}).DialContext,
		TLSClientConfig: &tls.Config{InsecureSkipVerify: insecure, MinVersion: tls.VersionTLS12}, // #nosec G402 -- only if the module declares the field and the admin sets it
	}
	tokenRT := tokenTransport()
	if mock, ok := ctx.Value(mockKey{}).(string); ok {
		// Module tests: every host is answered by the local mock server.
		transport = mockTransport(mock)
		tokenRT = mockTransport(mock)
	}
	rs := &runState{
		base:   bu,
		now:    t,
		tokens: map[string]string{},
		client: &http.Client{
			Timeout:   stepTimeout,
			Transport: transport,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 || req.URL.Scheme != "https" || req.URL.Host != bu.Host {
					return i18n.New("msg.module.redirect_same_host", req.URL.Redacted())
				}
				return nil
			},
		},
		// Token endpoints are public identity providers: always verified, never redirected.
		tokenClient: &http.Client{
			Timeout:       stepTimeout,
			Transport:     tokenRT,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	ctx, cancel := context.WithTimeout(ctx, totalTimeout)
	defer cancel()
	defer delete(vars, "item")
	status := map[string]string{} // step name → ok / failed (skipped steps have none)
	for _, st := range steps {
		if !allHold(st.when, vars, status) {
			delete(status, st.Name)
			continue
		}
		items := []string{""}
		if st.foreachNS != "" {
			items = lines(vars[st.foreachNS][st.foreachKey])
			if len(items) > maxForeach {
				return nil, i18n.New("msg.module.step_failed", m.ID, st.Name, i18n.New("msg.module.exec_foreach_max", st.Foreach, maxForeach))
			}
		}
		var stepErr error
		for _, item := range items {
			if st.foreachNS != "" {
				vars["item"] = map[string]string{"": item}
			}
			if stepErr = m.runStep(ctx, rs, st, vars); stepErr != nil {
				break
			}
		}
		delete(vars, "item")
		if stepErr != nil {
			if st.ContinueOnError && ctx.Err() == nil {
				status[st.Name] = "failed"
				continue
			}
			return nil, i18n.New("msg.module.step_failed", m.ID, st.Name, secretsOf(m, vars, rs).Replace(stepErr.Error()))
		}
		status[st.Name] = "ok"
	}
	return extracted, nil
}

type (
	mockKey  struct{}
	clockKey struct{}
)

// WithFixedTime makes Run use t as the current time (run.* values, signatures). Only for module tests.
func WithFixedTime(ctx context.Context, t time.Time) context.Context {
	return context.WithValue(ctx, clockKey{}, t)
}

// WithMockServer makes Run send every request (all hosts, TLS unverified) to addr (host:port). Only for
// module tests (autocert-cli module-test); manifests cannot set it.
func WithMockServer(ctx context.Context, addr string) context.Context {
	return context.WithValue(ctx, mockKey{}, addr)
}

func mockTransport(addr string) *http.Transport {
	return &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // #nosec G402 -- local mock server in module tests
	}
}

// applyDefaults fills empty fields with the default declared in the manifest.
func (m *Manifest) applyDefaults(vars Vars) {
	vars["cred"] = maps.Clone(vars["cred"])
	vars["cfg"] = maps.Clone(vars["cfg"])
	for ns, fields := range map[string][]Field{"cred": m.Fields, "cfg": m.ConfigFields} {
		for _, f := range fields {
			if f.Default == nil || strings.TrimSpace(vars[ns][f.Key]) != "" {
				continue
			}
			if vars[ns] == nil {
				vars[ns] = map[string]string{}
			}
			switch d := f.Default.(type) {
			case string:
				vars[ns][f.Key] = d
			case bool:
				vars[ns][f.Key] = strconv.FormatBool(d)
			case float64:
				vars[ns][f.Key] = strconv.FormatFloat(d, 'f', -1, 64)
			}
		}
	}
}

// Slug turns a certificate name into an object name: lower case, spaces as underscores.
func Slug(name string) string {
	s := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(name)), " ", "_")
	if s == "" {
		return "autocert_cert"
	}
	return s
}

// lines splits a textarea value into trimmed, non-empty lines.
func lines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// holds evaluates a when condition.
func (c cond) holds(vars Vars, status map[string]string) bool {
	switch c.kind {
	case "field":
		v := strings.TrimSpace(vars[c.ns][c.name])
		set := v != "" && v != "false" && v != "0"
		return set != c.neg
	case "ok", "failed":
		return status[c.stepName] == c.kind
	}
	return true
}

// allHold evaluates the conditions of a step (all must hold).
func allHold(conds []cond, vars Vars, status map[string]string) bool {
	for _, c := range conds {
		if !c.holds(vars, status) {
			return false
		}
	}
	return true
}

func (m *Manifest) runStep(ctx context.Context, rs *runState, st parsedStep, vars Vars) error {
	path, err := st.path.render(vars)
	if err != nil {
		return err
	}
	u, err := url.Parse(rs.base.String() + path)
	if err != nil || u.Host != rs.base.Host || u.Scheme != "https" {
		return i18n.New("msg.module.exec_path", st.Path, rs.base.Host)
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
	if err := rs.authenticate(ctx, req, []byte(body), st.auth, vars); err != nil {
		return err
	}
	resp, err := rs.client.Do(req)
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
		return i18n.New("msg.module.exec_http", resp.StatusCode, st.Method, st.Path, snippet)
	}
	var doc any
	parsed := false
	for name, ex := range st.extract {
		var val string
		if !ex.json {
			val = resp.Header.Get(ex.header)
		} else {
			if !parsed {
				if err := json.Unmarshal(data, &doc); err != nil {
					return i18n.New("msg.module.exec_not_json", st.Extract[name])
				}
				parsed = true
			}
			if val, err = ex.read(doc, vars); err != nil {
				return err
			}
		}
		if val == "" {
			return i18n.New("msg.module.exec_not_found", st.Extract[name])
		}
		vars["var"][name] = val
	}
	return nil
}

// read follows the path through a decoded JSON document; empty if not present.
func (ex extractor) read(doc any, vars Vars) (string, error) {
	cur := doc
	for _, seg := range ex.path {
		if seg.key != "" {
			switch v := cur.(type) {
			case map[string]any:
				cur = v[seg.key]
			case []any:
				i, err := strconv.Atoi(seg.key)
				if err != nil || i < 0 || i >= len(v) {
					return "", nil
				}
				cur = v[i]
			default:
				return "", nil
			}
		}
		if seg.hasSel {
			want, err := seg.selVal.render(vars)
			if err != nil {
				return "", err
			}
			list, _ := cur.([]any)
			cur = nil
			for _, el := range list {
				if obj, ok := el.(map[string]any); ok && scalar(obj[seg.selKey]) == want {
					cur = obj
					break
				}
			}
		}
	}
	switch cur.(type) {
	case map[string]any, []any:
		// Whole objects are returned as compact JSON (e.g. a session object).
		b, _ := json.Marshal(cur)
		return string(b), nil
	}
	return scalar(cur), nil
}

func scalar(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	}
	return ""
}

// secretsOf masks secret fields, the private key, extracted values (often tokens) and OAuth2 tokens in error texts,
// including JSON-escaped, URL-escaped, and base64-encoded encodings.
func secretsOf(m *Manifest, vars Vars, rs *runState) *strings.Replacer {
	var pairs []string
	seen := map[string]bool{}
	addVariant := func(s string) {
		if len(s) >= 4 && !seen[s] {
			seen[s] = true
			pairs = append(pairs, s, "***")
		}
	}
	add := func(s string) {
		if len(s) < 4 {
			return
		}
		addVariant(s)
		if j, err := json.Marshal(s); err == nil && len(j) > 2 {
			addVariant(string(j[1 : len(j)-1]))
		}
		addVariant(url.QueryEscape(s))
		addVariant(base64.StdEncoding.EncodeToString([]byte(s)))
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
	if rs != nil {
		for _, v := range rs.tokens {
			add(v)
		}
	}
	return strings.NewReplacer(pairs...)
}

// Values converts a JSON object (form values) into strings: numbers and booleans as in JSON.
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
		case []any:
			// Lists of strings (older configurations) become lines, as in a textarea.
			var parts []string
			for _, e := range x {
				s, ok := e.(string)
				if !ok {
					return nil, i18n.New("msg.module.exec_field_type", k)
				}
				parts = append(parts, s)
			}
			out[k] = strings.Join(parts, "\n")
		default:
			return nil, i18n.New("msg.module.exec_field_type", k)
		}
	}
	return out, nil
}

// CheckRequired reports the first missing required field.
func (m *Manifest) CheckRequired(cred, cfg map[string]string) error {
	for _, f := range m.Fields {
		if f.Required && strings.TrimSpace(cred[f.Key]) == "" {
			return i18n.New("msg.module.exec_field_missing", m.ID, f.Key)
		}
	}
	for _, f := range m.ConfigFields {
		if f.Required && strings.TrimSpace(cfg[f.Key]) == "" {
			return i18n.New("msg.module.exec_field_missing", m.ID, f.Key)
		}
	}
	return nil
}

// StepInfo describes a step for the review before activation (headers with names only).
type StepInfo struct {
	Action          string   `json:"action"`
	Name            string   `json:"name"`
	Method          string   `json:"method"`
	Path            string   `json:"path"`
	When            string   `json:"when,omitempty"`
	Foreach         string   `json:"foreach,omitempty"`
	ContinueOnError bool     `json:"continue_on_error,omitempty"`
	Auth            string   `json:"auth,omitempty"`
	AuthHost        string   `json:"auth_host,omitempty"` // second host contacted for a token
	Headers         []string `json:"headers,omitempty"`
	HasBody         bool     `json:"has_body"`
	Uses            []string `json:"uses"`
}

// Steps lists all steps in execution order including the placeholders used.
func (m *Manifest) Steps() []StepInfo {
	var out []StepInfo
	for _, action := range []string{"deploy", "present", "cleanup"} {
		for _, st := range m.parsed[action] {
			si := StepInfo{Action: action, Name: st.Name, Method: st.Method, Path: st.Path, HasBody: st.Body != "",
				When: st.When, Foreach: st.Foreach, ContinueOnError: st.ContinueOnError}
			uses := map[string]bool{}
			st.path.uses(uses)
			st.body.uses(uses)
			for k, t := range st.headers {
				si.Headers = append(si.Headers, k)
				t.uses(uses)
			}
			for _, ex := range st.extract {
				for _, seg := range ex.path {
					seg.selVal.uses(uses)
				}
			}
			for _, c := range st.when {
				if c.kind == "field" {
					uses[c.ns+"."+c.name] = true
				}
			}
			if st.foreachNS != "" {
				uses[st.Foreach] = true
			}
			if st.auth != nil && st.auth.typ != "none" {
				si.Auth, si.AuthHost = st.auth.typ, st.auth.tokenHost
				for _, t := range st.auth.t {
					t.uses(uses)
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
