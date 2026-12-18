package docs

import (
	"fmt"
	"regexp"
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

// Deep links from the UI ("05-…md#agent") use explicit <a id="…"></a> anchors; each one must exist in every
// language, otherwise the link silently lands at the top of the chapter in that language.
func TestAnchorsExistInEveryLanguage(t *testing.T) {
	anchor := regexp.MustCompile(`(?m)^<a id="([a-z0-9-]+)"></a>$`)
	entries, err := embeddedFS.ReadDir(DefaultLang)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		want, _ := embeddedFS.ReadFile(DefaultLang + "/" + e.Name())
		ids := anchor.FindAllStringSubmatch(string(want), -1)
		for _, lang := range Supported[1:] {
			got, _ := embeddedFS.ReadFile(lang + "/" + e.Name())
			for _, id := range ids {
				if !strings.Contains(string(got), id[0]) {
					t.Errorf("%s/%s lacks the anchor %q", lang, e.Name(), id[1])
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
	_, chapters := LoadAllForLang(DefaultLang)
	for i, c := range chapters {
		if want := fmt.Sprintf("%02d-", i+1); !strings.HasPrefix(c.ID, want) {
			t.Errorf("chapter file %q should start with %q: numbers must be unique and without gaps", c.ID, want)
		}
		if c.ID == changelogFile || c.ID == "design-decisions.md" {
			t.Errorf("%q must not be a manual chapter", c.ID)
		}
	}
	if NormalizeLang("EN-us") != "en" || NormalizeLang("fr") != "de" || NormalizeLang("") != "de" {
		t.Error("NormalizeLang liefert unerwartete Werte")
	}
}
