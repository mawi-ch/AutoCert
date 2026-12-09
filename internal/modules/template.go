package modules

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/mawi-ch/AutoCert/internal/i18n"
)

// Placeholders {{ns.name|filter}} or {{item|filter}} (current line of a foreach step); the filter is mandatory
// so every insertion is encoded deliberately.
var placeholderRe = regexp.MustCompile(`\{\{\s*([a-z]+)(?:\.([a-zA-Z0-9_]+))?\s*\|\s*([a-z0-9]+)\s*\}\}`)

type segment struct {
	lit              string
	ns, name, filter string
}

type tmpl []segment

func parseTemplate(s string, check func(ns, name, filter string) error) (tmpl, error) {
	var out tmpl
	last := 0
	for _, loc := range placeholderRe.FindAllStringSubmatchIndex(s, -1) {
		lit := s[last:loc[0]]
		if strings.Contains(lit, "{{") || strings.Contains(lit, "}}") {
			return nil, i18n.New("msg.module.tpl_placeholder", lit)
		}
		if lit != "" {
			out = append(out, segment{lit: lit})
		}
		seg := segment{ns: s[loc[2]:loc[3]], filter: s[loc[6]:loc[7]]}
		if loc[4] >= 0 {
			seg.name = s[loc[4]:loc[5]]
		}
		if err := check(seg.ns, seg.name, seg.filter); err != nil {
			return nil, err
		}
		out = append(out, seg)
		last = loc[1]
	}
	if rest := s[last:]; rest != "" {
		if strings.Contains(rest, "{{") || strings.Contains(rest, "}}") {
			return nil, i18n.New("msg.module.tpl_placeholder", rest)
		}
		out = append(out, segment{lit: rest})
	}
	return out, nil
}

// Vars are the values per namespace (cred, cfg, var, rec, cert; item holds the current foreach line under "").
type Vars map[string]map[string]string

// ref is the placeholder as written in the manifest, e.g. cfg.vips or item.
func (s segment) ref() string {
	if s.name == "" {
		return s.ns
	}
	return s.ns + "." + s.name
}

func (t tmpl) render(v Vars) (string, error) {
	var b strings.Builder
	for _, s := range t {
		if s.ns == "" {
			b.WriteString(s.lit)
			continue
		}
		val := v[s.ns][s.name]
		switch s.filter {
		case "json":
			j, _ := json.Marshal(val)
			b.Write(j)
		case "jsonpart":
			// JSON-escaped without the surrounding quotes, e.g. "{{rec.name|jsonpart}}." or "\"{{rec.value|jsonpart}}\""
			j, _ := json.Marshal(val)
			b.Write(j[1 : len(j)-1])
		case "url":
			b.WriteString(url.PathEscape(val))
		case "form":
			b.WriteString(url.QueryEscape(val))
		case "xml":
			var buf bytes.Buffer
			_ = xml.EscapeText(&buf, []byte(val))
			b.Write(buf.Bytes())
		case "b64":
			b.WriteString(base64.StdEncoding.EncodeToString([]byte(val)))
		case "range":
			// Content-Range of an upload that sends the whole value in one request, e.g. 0-1233/1234
			if val == "" {
				return "", i18n.New("msg.module.tpl_empty", s.ref())
			}
			b.WriteString("0-" + strconv.Itoa(len(val)-1) + "/" + strconv.Itoa(len(val)))
		case "txtlist":
			// lines as a JSON list of quoted TXT contents (["\"a\"","\"b\""]), e.g. for RRset APIs
			list := []string{} // empty ⇒ [] (for RRset APIs: delete the RRset)
			for _, line := range strings.Split(val, "\n") {
				if line != "" {
					list = append(list, `"`+strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(line)+`"`)
				}
			}
			j, _ := json.Marshal(list)
			b.Write(j)
		case "pem":
			b.WriteString(val) // only allowed for PEM data created by the server (see parseStep)
		case "raw":
			if strings.ContainsAny(val, "\r\n\x00") {
				return "", i18n.New("msg.module.tpl_newline", s.ref())
			}
			b.WriteString(val)
		}
	}
	return b.String(), nil
}

// uses adds the placeholders of t to set.
func (t tmpl) uses(set map[string]bool) {
	for _, s := range t {
		if s.ns != "" {
			set[s.ref()] = true
		}
	}
}
