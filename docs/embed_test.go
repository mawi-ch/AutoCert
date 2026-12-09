package docs

import (
	"strings"
	"testing"
)

// Every German file needs an English counterpart with the same name (and vice versa),
// otherwise the docs silently fall back or drift apart in one language.
func TestEveryLanguageHasTheSameFiles(t *testing.T) {
	names := map[string]map[string]bool{}
	for _, lang := range Supported {
		entries, err := embeddedFS.ReadDir(lang)
		if err != nil {
			t.Fatalf("Ordner %q fehlt: %v", lang, err)
		}
		names[lang] = map[string]bool{}
		for _, e := range entries {
			names[lang][e.Name()] = true
		}
	}
	for _, a := range Supported {
		for _, b := range Supported {
			for name := range names[a] {
				if !names[b][name] {
					t.Errorf("%s/%s hat keine Entsprechung in %s/", a, name, b)
				}
			}
		}
	}
}

func TestLoadAllForLangNumbersChaptersAndFallsBack(t *testing.T) {
	for _, lang := range Supported {
		changelog, chapters := LoadAllForLang(lang)
		if !strings.Contains(changelog, "AutoCert") {
			t.Errorf("%s: Changelog fehlt", lang)
		}
		if len(chapters) < 6 {
			t.Fatalf("%s: erwartet mindestens 6 Handbuchkapitel, erhalten %d", lang, len(chapters))
		}
		for i, c := range chapters {
			if !strings.HasPrefix(c.Title, strings.TrimSpace(string(rune('1'+i)))+". ") && i < 9 {
				t.Errorf("%s: Kapitel %q muss fortlaufend nummeriert sein (Position %d)", lang, c.Title, i+1)
			}
			if strings.Contains(c.ID, "und-") {
				t.Errorf("Dateiname %q ist nicht sprachneutral (englische Slugs erwartet)", c.ID)
			}
		}
	}
	if NormalizeLang("EN-us") != "en" || NormalizeLang("fr") != "de" || NormalizeLang("") != "de" {
		t.Error("NormalizeLang liefert unerwartete Werte")
	}
}
