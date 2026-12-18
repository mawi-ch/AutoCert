// Package docs embeds the project documentation (docs/<language>/*.md) into the binary so the
// web UI can serve the manual and changelog without extra files.
//
// Layout: one folder per language with identical file names, e.g. docs/de/02-installation-and-hardening.md
// and docs/en/02-installation-and-hardening.md. Manual chapters are the files with a two-digit prefix ("NN-");
// files without it (changelog.md, design-decisions.md) are not chapters.
package docs

import (
	"embed"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// A new language: create docs/<language>/ with the same file names and add it here.
//
//go:embed de/*.md en/*.md
var embeddedFS embed.FS

// DefaultLang is the fallback language for missing translations.
const DefaultLang = "de"

// Supported lists the available documentation languages (the embedded folders, default language first).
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

// chapterFile matches manual chapters; the two-digit prefix gives the order.
var chapterFile = regexp.MustCompile(`^\d{2}-[a-z0-9-]+\.md$`)

var leadingNumPrefix = regexp.MustCompile(`^(?:\d{1,2}\s*[–\-.:]\s*)`)

// NormalizeLang reduces any input (e.g. "en-US", "EN") to a supported language.
func NormalizeLang(lang string) string {
	lang = strings.ToLower(strings.TrimSpace(lang))
	for _, s := range Supported {
		if lang == s || strings.HasPrefix(lang, s+"-") || strings.HasPrefix(lang, s+"_") {
			return s
		}
	}
	return DefaultLang
}

// LoadAllForLang returns the changelog and consecutively numbered manual chapters (1..N) in the requested language.
// If a file is missing in the target language, it falls back to the default language.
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

	// The file list always comes from the default language so order and IDs are identical in all languages.
	entries, err := embeddedFS.ReadDir(DefaultLang)
	if err != nil {
		return changelog, nil
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && chapterFile.MatchString(e.Name()) {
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
