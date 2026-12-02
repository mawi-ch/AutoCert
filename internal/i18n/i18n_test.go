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

func TestCatalogsHaveSameKeysAndVerbs(t *testing.T) {
	for key, deMsg := range de {
		enMsg, ok := en[key]
		if !ok {
			t.Errorf("Schlüssel %q fehlt in English", key)
			continue
		}
		if a, b := strings.Join(verbs(deMsg), ""), strings.Join(verbs(enMsg), ""); a != b {
			t.Errorf("%s: Platzhalter weichen ab (de %q / en %q)", key, a, b)
		}
		if strings.TrimSpace(enMsg) == "" {
			t.Errorf("%s: englischer Text leer", key)
		}
	}
	for key := range en {
		if _, ok := de[key]; !ok {
			t.Errorf("Schlüssel %q existiert nur in English", key)
		}
	}
}

// Jeder im Quelltext verwendete Schlüssel "msg.…" muss im Katalog stehen.
func TestAllReferencedKeysExist(t *testing.T) {
	re := regexp.MustCompile(`"(msg\.[a-z0-9_]+(?:\.[a-z0-9_]+)+)"`)
	root := filepath.Join("..", "..")
	var missing []string
	for _, dir := range []string{"internal", "cmd"} {
		_ = filepath.Walk(filepath.Join(root, dir), func(p string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasPrefix(filepath.Base(p), "messages_") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			b, _ := os.ReadFile(p)
			for _, m := range re.FindAllStringSubmatch(string(b), -1) {
				if _, ok := de[m[1]]; !ok {
					missing = append(missing, fmt.Sprintf("%s: %s", filepath.ToSlash(p), m[1]))
				}
			}
			return nil
		})
	}
	if len(missing) > 0 {
		t.Errorf("unbekannte Meldungsschlüssel:\n  %s", strings.Join(missing, "\n  "))
	}
}

func TestParseAcceptLanguage(t *testing.T) {
	cases := map[string]Lang{
		"":                        DE,
		"en":                      EN,
		"en-US,en;q=0.9,de;q=0.8": EN,
		"de-CH,de;q=0.9":          DE,
		"fr-FR,fr;q=0.9,en;q=0.5": EN, // erste unterstützte Sprache
		"fr":                      DE,
		"EN_gb":                   EN,
	}
	for in, want := range cases {
		if got := Parse(in); got != want {
			t.Errorf("Parse(%q) = %s, erwartet %s", in, got, want)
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
		t.Errorf("unbekannter Schlüssel muss als Text erscheinen: %q", got)
	}

	e := New("msg.store.tenant_slug_exists", "acme")
	if e.Error() != `Mandanten-Slug "acme" existiert bereits` || e.Localize(EN) != `Tenant slug "acme" already exists` {
		t.Errorf("Error()/Localize: %q / %q", e.Error(), e.Localize(EN))
	}
	if !errors.Is(fmt.Errorf("umschlossen: %w", e), e) {
		t.Error("errors.Is muss über Wrapper funktionieren")
	}

	// Verschachtelung: Ursache wird mitübersetzt
	inner := New("msg.store.user_not_found")
	outer := Wrap("msg.api.subca_not_found", inner)
	if got := outer.Localize(EN); got != "Issuing sub-CA not found: User not found" {
		t.Errorf("verschachtelt: %q", got)
	}
	if !errors.Is(outer, inner) {
		t.Error("Wrap muss die Ursache erreichbar halten")
	}
	if got := Message(EN, errors.New("technischer Fehler")); got != "technischer Fehler" {
		t.Errorf("fremde Fehler bleiben unverändert: %q", got)
	}
	if Key(fmt.Errorf("x: %w", e)) != "msg.store.tenant_slug_exists" || Key(errors.New("x")) != "" {
		t.Error("Key()")
	}
}
