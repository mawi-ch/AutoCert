package docs

import (
	"embed"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

//go:embed files/*.md files/en/*.md
var embeddedFS embed.FS

type DocEntry struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Content string `json:"content"`
}

var leadingNumPrefix = regexp.MustCompile(`^(?:\d{1,2}\s*[–\-.:]\s*)`)

// LoadAll returns the German changelog and manual chapters for backwards compatibility.
func LoadAll() (changelog string, chapters []DocEntry) {
	return LoadAllForLang("de")
}

// LoadAllForLang returns the changelog and sequentially numbered manual chapters (1..N)
// for the requested language ("de" or "en", falling back to "de" for missing files).
func LoadAllForLang(lang string) (changelog string, chapters []DocEntry) {
	lang = strings.ToLower(strings.TrimSpace(lang))
	if lang != "en" {
		lang = "de"
	}

	if lang == "en" {
		if raw, err := embeddedFS.ReadFile("files/CHANGELOG.en.md"); err == nil {
			changelog = string(raw)
		}
	}
	if changelog == "" {
		if raw, err := embeddedFS.ReadFile("files/CHANGELOG.md"); err == nil {
			changelog = string(raw)
		}
	}

	entries, err := embeddedFS.ReadDir("files")
	if err != nil {
		return changelog, nil
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".md") {
			name := e.Name()
			if name == "CHANGELOG.md" || name == "CHANGELOG.en.md" ||
				name == "00-design-interview.md" || name == "01-implementierungsplan.md" {
				continue
			}
			names = append(names, name)
		}
	}
	sort.Strings(names)

	for idx, name := range names {
		var raw []byte
		var rErr error
		if lang == "en" {
			raw, rErr = embeddedFS.ReadFile("files/en/" + name)
		}
		if rErr != nil || len(raw) == 0 {
			raw, rErr = embeddedFS.ReadFile("files/" + name)
		}
		if rErr != nil {
			continue
		}
		text := string(raw)
		rawTitle := strings.TrimSuffix(name, ".md")
		lines := strings.Split(text, "\n")
		for i, line := range lines {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "# ") {
				rawTitle = strings.TrimSpace(strings.TrimPrefix(trimmed, "# "))
				clean := strings.TrimSpace(leadingNumPrefix.ReplaceAllString(rawTitle, ""))
				numbered := fmt.Sprintf("%d. %s", idx+1, clean)
				rawTitle = numbered
				lines[i] = "# " + numbered
				text = strings.Join(lines, "\n")
				break
			}
		}
		chapters = append(chapters, DocEntry{
			ID:      name,
			Title:   rawTitle,
			Content: text,
		})
	}
	return changelog, chapters
}
