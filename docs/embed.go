// Package docs bettet die Projektdokumentation (docs/<sprache>/*.md) ins Binary ein, damit die
// Web-UI Handbuch und Changelog ohne zusätzliche Dateien ausliefern kann.
//
// Layout: pro Sprache ein Ordner mit identischen Dateinamen, z. B. docs/de/02-installation-and-hardening.md
// und docs/en/02-installation-and-hardening.md. Das Changelog liegt als changelog.md im jeweiligen Ordner.
package docs

import (
	"embed"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Eine neue Sprache: Ordner docs/<sprache>/ mit denselben Dateinamen anlegen und hier ergänzen.
//
//go:embed de/*.md en/*.md
var embeddedFS embed.FS

// DefaultLang ist die Fallback-Sprache für fehlende Übersetzungen.
const DefaultLang = "de"

// Supported listet die verfügbaren Dokumentationssprachen (die eingebetteten Ordner, Standardsprache zuerst).
var Supported = embeddedLangs()

func embeddedLangs() []string {
	entries, _ := embeddedFS.ReadDir(".")
	langs := []string{DefaultLang}
	for _, e := range entries {
		if e.IsDir() && e.Name() != DefaultLang {
			langs = append(langs, e.Name())
		}
	}
	return langs
}

type DocEntry struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Content string `json:"content"`
}

const changelogFile = "changelog.md"

// Kapitel, die nicht Teil des nummerierten Handbuchs sind (Entscheidungsprotokoll & Architekturplan).
var excludedFromManual = map[string]bool{
	changelogFile:               true,
	"00-design-interview.md":    true,
	"01-implementation-plan.md": true,
}

var leadingNumPrefix = regexp.MustCompile(`^(?:\d{1,2}\s*[–\-.:]\s*)`)

// NormalizeLang reduziert beliebige Eingaben (z. B. "en-US", "EN") auf eine unterstützte Sprache.
func NormalizeLang(lang string) string {
	lang = strings.ToLower(strings.TrimSpace(lang))
	for _, s := range Supported {
		if lang == s || strings.HasPrefix(lang, s+"-") || strings.HasPrefix(lang, s+"_") {
			return s
		}
	}
	return DefaultLang
}

// LoadAll liefert Changelog und Handbuch in der Standardsprache (Rückwärtskompatibilität).
func LoadAll() (changelog string, chapters []DocEntry) {
	return LoadAllForLang(DefaultLang)
}

// LoadAllForLang liefert Changelog und fortlaufend nummerierte Handbuchkapitel (1..N) in der gewünschten Sprache.
// Fehlt eine Datei in der Zielsprache, wird auf die Standardsprache zurückgefallen.
func LoadAllForLang(lang string) (changelog string, chapters []DocEntry) {
	lang = NormalizeLang(lang)
	read := func(name string) ([]byte, bool) {
		for _, l := range []string{lang, DefaultLang} {
			if raw, err := embeddedFS.ReadFile(l + "/" + name); err == nil && len(raw) > 0 {
				return raw, true
			}
		}
		return nil, false
	}

	if raw, ok := read(changelogFile); ok {
		changelog = string(raw)
	}

	// Die Dateiliste kommt immer aus der Standardsprache, damit Reihenfolge und IDs in allen Sprachen identisch sind.
	entries, err := embeddedFS.ReadDir(DefaultLang)
	if err != nil {
		return changelog, nil
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".md") && !excludedFromManual[e.Name()] {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)

	for idx, name := range names {
		raw, ok := read(name)
		if !ok {
			continue
		}
		text := string(raw)
		title := strings.TrimSuffix(name, ".md")
		lines := strings.Split(text, "\n")
		for i, line := range lines {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "# ") {
				clean := strings.TrimSpace(leadingNumPrefix.ReplaceAllString(strings.TrimSpace(strings.TrimPrefix(trimmed, "# ")), ""))
				title = fmt.Sprintf("%d. %s", idx+1, clean)
				lines[i] = "# " + title
				text = strings.Join(lines, "\n")
				break
			}
		}
		chapters = append(chapters, DocEntry{ID: name, Title: title, Content: text})
	}
	return changelog, chapters
}
