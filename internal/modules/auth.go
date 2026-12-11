package modules

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/i18n"
	"github.com/mawi-ch/AutoCert/internal/netguard"
)

// Overridable in tests.
var (
	now            = time.Now
	tokenTransport = func() http.RoundTripper {
		return &http.Transport{
			Proxy:           netguard.Proxy(netguard.Options{BlockLoopback: true}),
			DialContext:     netguard.Dialer(15*time.Second, netguard.Options{BlockLoopback: true}).DialContext,
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		}
	}
)

// authenticate adds the credentials of a (the step's or the manifest's auth) to req.
func (rs *runState) authenticate(ctx context.Context, req *http.Request, body []byte, a *parsedAuth, vars Vars) error {
	if a == nil || a.typ == "none" {
		return nil
	}
	val := map[string]string{}
	for k, t := range a.t {
		v, err := t.render(vars)
		if err != nil {
			return err
		}
		val[k] = v
	}
	switch a.typ {
	case "basic":
		req.SetBasicAuth(val["username"], val["password"])
	case "aws_sigv4":
		signV4(req, body, val["access_key"], val["secret_key"], val["session_token"], val["region"], val["service"], rs.now)
	case "exoscale_v2":
		signExoscaleV2(req, body, val["access_key"], val["secret_key"], rs.now)
	case "oauth2_client_credentials":
		tok, err := rs.token(ctx, a.tokenHost, val)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	return nil
}

// token fetches (once per run) an OAuth2 access token with the client-credentials grant from the fixed token host.
func (rs *runState) token(ctx context.Context, host string, val map[string]string) (string, error) {
	u, err := url.Parse(val["token_url"])
	if err != nil || u.Scheme != "https" || u.Host != host {
		return "", i18n.New("msg.module.exec_token_url", host)
	}
	key := u.String() + "\x00" + val["client_id"]
	if tok := rs.tokens[key]; tok != "" {
		return tok, nil
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {val["client_id"]}, "client_secret": {val["client_secret"]}}
	if val["scope"] != "" {
		form.Set("scope", val["scope"])
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "AutoCert-Module/1")
	resp, err := rs.tokenClient.Do(req)
	if err != nil {
		return "", i18n.New("msg.module.exec_token", host, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if resp.StatusCode != http.StatusOK || json.Unmarshal(data, &out) != nil || out.AccessToken == "" {
		return "", i18n.New("msg.module.exec_token", host, "HTTP "+resp.Status)
	}
	rs.tokens[key] = out.AccessToken
	return out.AccessToken, nil
}

// signExoscaleV2 signs req with the Exoscale API v2 scheme (EXO2-HMAC-SHA256): HMAC-SHA256 over
// "METHOD PATH\nBODY\nQUERY VALUES\nHEADER VALUES\nEXPIRES", valid for five minutes.
func signExoscaleV2(req *http.Request, body []byte, accessKey, secretKey string, t time.Time) {
	expires := strconv.FormatInt(t.Add(5*time.Minute).Unix(), 10)
	query := req.URL.Query()
	names := make([]string, 0, len(query))
	for k := range query {
		names = append(names, k)
	}
	sort.Strings(names)
	var values strings.Builder
	for _, k := range names {
		values.WriteString(query.Get(k))
	}
	msg := req.Method + " " + req.URL.EscapedPath() + "\n" + string(body) + "\n" + values.String() + "\n\n" + expires
	mac := hmac.New(sha256.New, []byte(secretKey))
	mac.Write([]byte(msg))
	auth := "EXO2-HMAC-SHA256 credential=" + accessKey
	if len(names) > 0 {
		auth += ",signed-query-args=" + strings.Join(names, ";")
	}
	req.Header.Set("Authorization", auth+",expires="+expires+",signature="+base64.StdEncoding.EncodeToString(mac.Sum(nil)))
}

// signV4 signs req with AWS Signature Version 4 (headers host, x-amz-date, content-type and the session token).
func signV4(req *http.Request, body []byte, accessKey, secretKey, sessionToken, region, service string, t time.Time) {
	amzDate := t.UTC().Format("20060102T150405Z")
	day := amzDate[:8]
	req.Header.Set("X-Amz-Date", amzDate)
	if sessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", sessionToken)
	}
	headers := map[string]string{"host": req.URL.Host, "x-amz-date": amzDate}
	if ct := req.Header.Get("Content-Type"); ct != "" {
		headers["content-type"] = ct
	}
	for k, vals := range req.Header {
		lk := strings.ToLower(k)
		if !strings.HasPrefix(lk, "x-amz-") || len(vals) == 0 {
			continue
		}
		trimmed := make([]string, 0, len(vals))
		for _, v := range vals {
			trimmed = append(trimmed, strings.TrimSpace(v))
		}
		headers[lk] = strings.Join(trimmed, ",")
	}
	names := make([]string, 0, len(headers))
	for k := range headers {
		names = append(names, k)
	}
	sort.Strings(names)
	var canonHeaders strings.Builder
	for _, k := range names {
		canonHeaders.WriteString(k + ":" + strings.TrimSpace(headers[k]) + "\n")
	}
	signed := strings.Join(names, ";")

	// Path segments are escaped again (non-S3 services expect the already escaped path to be encoded twice).
	segs := strings.Split(req.URL.EscapedPath(), "/")
	for i, s := range segs {
		segs[i] = awsEscape(s)
	}
	canonURI := strings.Join(segs, "/")
	if canonURI == "" {
		canonURI = "/"
	}
	q := req.URL.Query()
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var pairs []string
	for _, k := range keys {
		vals := append([]string(nil), q[k]...)
		sort.Strings(vals)
		for _, v := range vals {
			pairs = append(pairs, awsEscape(k)+"="+awsEscape(v))
		}
	}
	payload := sha256.Sum256(body)
	canonical := strings.Join([]string{req.Method, canonURI, strings.Join(pairs, "&"), canonHeaders.String(), signed, hex.EncodeToString(payload[:])}, "\n")
	credScope := day + "/" + region + "/" + service + "/aws4_request"
	hashed := sha256.Sum256([]byte(canonical))
	toSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + credScope + "\n" + hex.EncodeToString(hashed[:])
	key := []byte("AWS4" + secretKey)
	for _, part := range []string{day, region, service, "aws4_request"} {
		key = hmacSHA256(key, part)
	}
	sig := hex.EncodeToString(hmacSHA256(key, toSign))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+accessKey+"/"+credScope+", SignedHeaders="+signed+", Signature="+sig)
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

// awsEscape percent-encodes everything except the unreserved characters (RFC 3986), as SigV4 requires.
func awsEscape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			b.WriteString("%" + strings.ToUpper(hex.EncodeToString([]byte{c})))
		}
	}
	return b.String()
}
