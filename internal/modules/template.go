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

// Placeholders {{ns.name|filter}} or {{item|filter}} (current line of a foreach step), optionally with a
// fallback for empty values: {{cfg.cert_name ?? cert.slug|url}}. The filter is mandatory so every insertion
// is encoded deliberately.
var placeholderRe = regexp.MustCompile(`\{\{\s*([a-z]+)(?:\.([a-zA-Z0-9_]+))?(?:\s*\?\?\s*([a-z]+)\.([a-zA-Z0-9_]+))?\s*\|\s*([a-z0-9]+)\s*\}\}`)

// Repeated sections {{#each ns.name|sep}}…{{item|filter}}…{{/each}}: the inner part once per line of the
// value, joined with the literal separator sep (may be empty), e.g. one JSON object per TXT value.
var eachRe = regexp.MustCompile(`\{\{#each\s+([a-z]+)\.([a-zA-Z0-9_]+)\s*\|([^{}]{0,8})\}\}([\s\S]*?)\{\{/each\}\}`)

type segment struct {
	lit                  string
	ns, name, filter     string
	fallbackNS, fallback string
	each                 *eachBlock
}

type eachBlock struct {
	ns, name, sep string
	body          tmpl
}

type tmpl []segment

// checkFunc validates a placeholder; filter "" marks the source of an each block, inEach whether
// {{item|…}} refers to an each block.
type checkFunc func(ns, name, filter string, inEach bool) error

func parseTemplate(s string, check checkFunc) (tmpl, error) {
	var out tmpl
	last := 0
	for _, loc := range eachRe.FindAllStringSubmatchIndex(s, -1) {
		before, err := parsePlain(s[last:loc[0]], check, false)
		if err != nil {
			return nil, err
		}
		out = append(out, before...)
		blk := &eachBlock{ns: s[loc[2]:loc[3]], name: s[loc[4]:loc[5]], sep: s[loc[6]:loc[7]]}
		if err := check(blk.ns, blk.name, "", false); err != nil {
			return nil, err
		}
		if blk.body, err = parsePlain(s[loc[8]:loc[9]], check, true); err != nil {
			return nil, err
		}
		out = append(out, segment{each: blk})
		last = loc[1]
	}
	rest, err := parsePlain(s[last:], check, false)
	if err != nil {
		return nil, err
	}
	return append(out, rest...), nil
}

func parsePlain(s string, check checkFunc, inEach bool) (tmpl, error) {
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
		seg := segment{ns: s[loc[2]:loc[3]], filter: s[loc[10]:loc[11]]}
		if loc[4] >= 0 {
			seg.name = s[loc[4]:loc[5]]
		}
		if err := check(seg.ns, seg.name, seg.filter, inEach); err != nil {
			return nil, err
		}
		if loc[6] >= 0 {
			seg.fallbackNS, seg.fallback = s[loc[6]:loc[7]], s[loc[8]:loc[9]]
			if err := check(seg.fallbackNS, seg.fallback, seg.filter, inEach); err != nil {
				return nil, err
			}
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
	const maxRenderedBytes = 256 * 1024
	var b strings.Builder
	for _, s := range t {
		if s.each != nil {
			inner := Vars{}
			for k, m := range v {
				inner[k] = m
			}
			rows := lines(v[s.each.ns][s.each.name])
			if len(rows) > maxForeach {
				return "", i18n.New("msg.module.exec_foreach_max", s.each.ns+"."+s.each.name, maxForeach)
			}
			for i, line := range rows {
				if i > 0 {
					b.WriteString(s.each.sep)
				}
				inner["item"] = map[string]string{"": line}
				part, err := s.each.body.render(inner)
				if err != nil {
					return "", err
				}
				b.WriteString(part)
				if b.Len() > maxRenderedBytes {
					return "", i18n.New("msg.module.exec_foreach_max", s.each.ns+"."+s.each.name, maxForeach)
				}
			}
			continue
		}
		if s.ns == "" {
			b.WriteString(s.lit)
			continue
		}
		val := v[s.ns][s.name]
		if s.fallbackNS != "" && strings.TrimSpace(val) == "" {
			val = v[s.fallbackNS][s.fallback]
		}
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
		case "urlpath":
			// a/b/c: every segment escaped, slashes kept; empty and dot segments are refused
			segs := strings.Split(strings.Trim(val, "/"), "/")
			for i, sg := range segs {
				if sg == "" || sg == "." || sg == ".." {
					return "", i18n.New("msg.module.tpl_urlpath", s.ref())
				}
				segs[i] = url.PathEscape(sg)
			}
			b.WriteString(strings.Join(segs, "/"))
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
		if b.Len() > maxRenderedBytes {
			return "", i18n.New("msg.module.exec_foreach_max", "template", maxForeach)
		}
	}
	return b.String(), nil
}

// uses adds the placeholders of t to set.
func (t tmpl) uses(set map[string]bool) {
	for _, s := range t {
		if s.each != nil {
			set[s.each.ns+"."+s.each.name] = true
			s.each.body.uses(set)
		}
		if s.ns != "" {
			set[s.ref()] = true
		}
		if s.fallbackNS != "" {
			set[s.fallbackNS+"."+s.fallback] = true
		}
	}
}
