package modules

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"time"
)

// TestFile is module.test.json: cases that run an action against a local mock server and compare the requests.
// It lives next to module.json in the module repository and is not part of the module ZIP.
type TestFile struct {
	Cases []TestCase `json:"cases"`
}

// TestCase runs one action. Responses are matched in order by "METHOD /path-prefix"; unmatched requests get
// 200 {}. Expect lists every request in order ("METHOD /path?query" exactly as sent).
type TestCase struct {
	Name        string            `json:"name"`
	Action      string            `json:"action"`
	Values      Vars              `json:"values"`
	Responses   []TestResponse    `json:"responses,omitempty"`
	Expect      []TestRequest     `json:"expect"`
	ExpectError bool              `json:"expect_error,omitempty"`
	ExpectVars  map[string]string `json:"expect_vars,omitempty"`
}

type TestResponse struct {
	Request string            `json:"request"`
	Status  int               `json:"status,omitempty"`
	Body    string            `json:"body,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
}

type TestRequest struct {
	Request      string            `json:"request"`
	Host         string            `json:"host,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
	BodyContains []string          `json:"body_contains,omitempty"`
	Body         *string           `json:"body,omitempty"`
}

// TestTime is the fixed current time of module tests (run.timestamp = 20260102_030405).
var TestTime = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

// sampleCert are the cert.* values when a case sets none.
var sampleCert = map[string]string{
	"pem":           "-----BEGIN CERTIFICATE-----\nTEST-LEAF\n-----END CERTIFICATE-----\n",
	"chain":         "-----BEGIN CERTIFICATE-----\nTEST-ISSUER\n-----END CERTIFICATE-----\n",
	"fullchain":     "-----BEGIN CERTIFICATE-----\nTEST-LEAF\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nTEST-ISSUER\n-----END CERTIFICATE-----\n",
	"key":           "-----BEGIN PRIVATE KEY-----\nTEST-KEY\n-----END PRIVATE KEY-----\n",
	"fullchain_key": "-----BEGIN CERTIFICATE-----\nTEST-LEAF\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nTEST-ISSUER\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\nTEST-KEY\n-----END PRIVATE KEY-----\n",
	"name":          "Web Portal", "slug": "web_portal", "cn": "portal.example.com", "serial": "0a1b2c", "sha256": "ab12", "sha1": "cd34",
}

// SelfTest runs all cases of a test file and returns one line per failure (empty: all passed).
func (m *Manifest) SelfTest(raw []byte) ([]string, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var tf TestFile
	if err := dec.Decode(&tf); err != nil {
		return nil, err
	}
	if len(tf.Cases) == 0 {
		return nil, fmt.Errorf("no test cases")
	}
	var failures []string
	for i, tc := range tf.Cases {
		for _, f := range m.runCase(tc) {
			failures = append(failures, fmt.Sprintf("case %d (%s): %s", i+1, tc.Name, f))
		}
	}
	return failures, nil
}

type seenRequest struct {
	line, host, body string
	header           http.Header
}

func (m *Manifest) runCase(tc TestCase) []string {
	var (
		mu   sync.Mutex
		seen []seenRequest
	)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		line := r.Method + " " + r.URL.RequestURI()
		mu.Lock()
		seen = append(seen, seenRequest{line: line, host: r.Host, body: string(b), header: r.Header.Clone()})
		mu.Unlock()
		for _, resp := range tc.Responses {
			method, prefix, _ := strings.Cut(resp.Request, " ")
			if method == r.Method && strings.HasPrefix(r.URL.RequestURI(), prefix) {
				for k, v := range resp.Headers {
					w.Header().Set(k, v)
				}
				if resp.Status != 0 {
					w.WriteHeader(resp.Status)
				}
				_, _ = io.WriteString(w, resp.Body)
				return
			}
		}
		_, _ = io.WriteString(w, "{}")
	}))
	defer srv.Close()

	vars := Vars{}
	for ns, vals := range tc.Values {
		vars[ns] = map[string]string{}
		for k, v := range vals {
			vars[ns][k] = v
		}
	}
	if m.Kind == KindTarget && vars["cert"] == nil {
		vars["cert"] = map[string]string{}
		for k, v := range sampleCert {
			if (k != "key" && k != "fullchain_key") || m.NeedsPrivateKey {
				vars["cert"][k] = v
			}
		}
	}
	if m.BaseURL == "" { // then base_url is a declared field (see validate)
		ns := "cred"
		for _, c := range m.ConfigFields {
			if c.Key == "base_url" {
				ns = "cfg"
			}
		}
		if vars[ns] == nil {
			vars[ns] = map[string]string{}
		}
		if vars[ns]["base_url"] == "" {
			vars[ns]["base_url"] = "https://appliance.example"
		}
	}
	ctx := WithFixedTime(WithMockServer(context.Background(), strings.TrimPrefix(srv.URL, "https://")), TestTime)
	out, err := m.Run(ctx, tc.Action, vars)

	var fails []string
	if tc.ExpectError != (err != nil) {
		fails = append(fails, fmt.Sprintf("error = %v, expect_error = %v", err, tc.ExpectError))
	}
	for k, v := range tc.ExpectVars {
		if out[k] != v {
			fails = append(fails, fmt.Sprintf("var %s = %q, want %q", k, out[k], v))
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != len(tc.Expect) {
		var got []string
		for _, s := range seen {
			got = append(got, s.line)
		}
		fails = append(fails, fmt.Sprintf("%d requests, want %d: %q", len(seen), len(tc.Expect), got))
	}
	for i := 0; i < len(seen) && i < len(tc.Expect); i++ {
		s, e := seen[i], tc.Expect[i]
		if s.line != e.Request {
			fails = append(fails, fmt.Sprintf("request %d: %q, want %q", i+1, s.line, e.Request))
		}
		if e.Host != "" && s.host != e.Host {
			fails = append(fails, fmt.Sprintf("request %d: host %q, want %q", i+1, s.host, e.Host))
		}
		for k, v := range e.Headers {
			if got := s.header.Get(k); got != v {
				fails = append(fails, fmt.Sprintf("request %d: header %s = %q, want %q", i+1, k, got, v))
			}
		}
		for _, sub := range e.BodyContains {
			if !strings.Contains(s.body, sub) {
				fails = append(fails, fmt.Sprintf("request %d: body does not contain %q (body %q)", i+1, sub, s.body))
			}
		}
		if e.Body != nil && s.body != *e.Body {
			fails = append(fails, fmt.Sprintf("request %d: body %q, want %q", i+1, s.body, *e.Body))
		}
	}
	return fails
}
