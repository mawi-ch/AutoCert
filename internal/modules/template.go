package modules

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// Platzhalter {{ns.name|filter}}; der Filter ist Pflicht, damit jede Einsetzung bewusst kodiert wird.
var placeholderRe = regexp.MustCompile(`\{\{\s*([a-z]+)\.([a-zA-Z0-9_]+)\s*\|\s*([a-z0-9]+)\s*\}\}`)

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
			return nil, fmt.Errorf("ungültiger Platzhalter in %q (Form {{bereich.name|filter}})", lit)
		}
		if lit != "" {
			out = append(out, segment{lit: lit})
		}
		seg := segment{ns: s[loc[2]:loc[3]], name: s[loc[4]:loc[5]], filter: s[loc[6]:loc[7]]}
		if err := check(seg.ns, seg.name, seg.filter); err != nil {
			return nil, err
		}
		out = append(out, seg)
		last = loc[1]
	}
	if rest := s[last:]; rest != "" {
		if strings.Contains(rest, "{{") || strings.Contains(rest, "}}") {
			return nil, fmt.Errorf("ungültiger Platzhalter in %q (Form {{bereich.name|filter}})", rest)
		}
		out = append(out, segment{lit: rest})
	}
	return out, nil
}

// Vars sind die Werte je Bereich (cred, cfg, var, rec, cert).
type Vars map[string]map[string]string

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
		case "url":
			b.WriteString(url.PathEscape(val))
		case "b64":
			b.WriteString(base64.StdEncoding.EncodeToString([]byte(val)))
		case "txtlist":
			// Zeilen als JSON-Liste von TXT-Inhalten in Anführungszeichen (["\"a\"","\"b\""]), z. B. für RRset-APIs
			list := []string{} // leer ⇒ [] (bei RRset-APIs: RRset löschen)
			for _, line := range strings.Split(val, "\n") {
				if line != "" {
					list = append(list, `"`+strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(line)+`"`)
				}
			}
			j, _ := json.Marshal(list)
			b.Write(j)
		case "pem":
			b.WriteString(val) // nur für vom Server erzeugte PEM-Daten zugelassen (siehe parseStep)
		case "raw":
			if strings.ContainsAny(val, "\r\n\x00") {
				return "", fmt.Errorf("{{%s.%s}} enthält Zeilenumbrüche und darf nicht roh in einen Header", s.ns, s.name)
			}
			b.WriteString(val)
		}
	}
	return b.String(), nil
}
