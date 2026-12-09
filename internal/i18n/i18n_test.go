package i18n

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var verb = regexp.MustCompile(`%[-+# 0-9.]*[a-zA-Z%]`)

func verbs(s string) []string {
	var out []string
	for _, v := range verb.FindAllString(s, -1) {
		if v != "%%" {
			out = append(out, v)
		}
	}
	return out
}

// Every catalog has exactly the keys of the reference language with the same format verbs.
func TestCatalogsHaveSameKeysAndVerbs(t *testing.T) {
	ref := catalogs[Default]
	for lang, cat := range catalogs {
		if lang == Default {
			continue
		}
		for key, refMsg := range ref {
			msg, ok := cat[key]
			if !ok {
				t.Errorf("key %q missing in %s", key, lang)
				continue
			}
			if a, b := strings.Join(verbs(refMsg), ""), strings.Join(verbs(msg), ""); a != b {
				t.Errorf("%s: format verbs differ (%s %q / %s %q)", key, Default, a, lang, b)
			}
			if strings.TrimSpace(msg) == "" {
				t.Errorf("%s: empty text in %s", key, lang)
			}
		}
		for key := range cat {
			if _, ok := ref[key]; !ok {
				t.Errorf("key %q only exists in %s", key, lang)
			}
		}
	}
}

func TestSupportedStartsWithDefault(t *testing.T) {
	s := Supported()
	if len(s) != len(catalogs) || s[0] != Default {
		t.Fatalf("Supported() = %v", s)
	}
}

// Every key "msg.…" used in the source code must be in the catalog, and every catalog key must be referenced.
func TestAllReferencedKeysExistAndNoUnusedKeys(t *testing.T) {
	re := regexp.MustCompile(`"(msg\.[a-z0-9_]+(?:\.[a-z0-9_]+)+)"`)
	root := filepath.Join("..", "..")
	var missing []string
	used := map[string]bool{}
	for _, dir := range []string{"internal", "cmd"} {
		_ = filepath.Walk(filepath.Join(root, dir), func(p string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasPrefix(filepath.Base(p), "messages_") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			b, _ := os.ReadFile(p)
			for _, m := range re.FindAllStringSubmatch(string(b), -1) {
				used[m[1]] = true
				if _, ok := de[m[1]]; !ok {
					missing = append(missing, fmt.Sprintf("%s: %s", filepath.ToSlash(p), m[1]))
				}
			}
			return nil
		})
	}
	if len(missing) > 0 {
		t.Errorf("unknown message keys:\n  %s", strings.Join(missing, "\n  "))
	}
	var unused []string
	for k := range de {
		if !used[k] {
			unused = append(unused, k)
		}
	}
	if len(unused) > 0 {
		t.Errorf("unused message keys in catalog:\n  %s", strings.Join(unused, "\n  "))
	}
}

func TestParseAcceptLanguage(t *testing.T) {
	cases := map[string]Lang{
		"":                        DE,
		"en":                      EN,
		"en-US,en;q=0.9,de;q=0.8": EN,
		"de-CH,de;q=0.9":          DE,
		"fr-FR,fr;q=0.9,en;q=0.5": EN, // first supported language
		"fr":                      DE,
		"EN_gb":                   EN,
	}
	for in, want := range cases {
		if got := Parse(in); got != want {
			t.Errorf("Parse(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestTranslateAndErrors(t *testing.T) {
	if got := T(EN, "msg.api.user_not_found"); got != "User not found" {
		t.Errorf("EN: %q", got)
	}
	if got := T(DE, "msg.api.user_not_found"); got != "Benutzer nicht gefunden" {
		t.Errorf("DE: %q", got)
	}
	if got := T(EN, "msg.does.not_exist"); got != "msg.does.not_exist" {
		t.Errorf("unknown key must be returned verbatim: %q", got)
	}

	e := New("msg.store.tenant_slug_exists", "acme")
	if e.Error() != `Mandanten-Slug "acme" existiert bereits` || e.Localize(EN) != `Tenant slug "acme" already exists` {
		t.Errorf("Error()/Localize: %q / %q", e.Error(), e.Localize(EN))
	}
	if !errors.Is(fmt.Errorf("wrapped: %w", e), e) {
		t.Error("errors.Is must work through wrapped errors")
	}

	// nesting: the cause is translated as well
	inner := New("msg.store.user_not_found")
	outer := Wrap("msg.api.subca_not_found", inner)
	if got := outer.Localize(EN); got != "Issuing sub-CA not found: User not found" {
		t.Errorf("nested: %q", got)
	}
	if !errors.Is(outer, inner) {
		t.Error("Wrap must keep inner error reachable")
	}
	if got := Message(EN, errors.New("technical error")); got != "technical error" {
		t.Errorf("foreign errors must remain unchanged: %q", got)
	}
	if Key(fmt.Errorf("x: %w", e)) != "msg.store.tenant_slug_exists" || Key(errors.New("x")) != "" {
		t.Error("Key()")
	}
}
