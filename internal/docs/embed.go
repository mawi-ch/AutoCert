package docs

import (
	"embed"
	"sort"
	"strings"
)

//go:embed files/*.md
var embeddedFS embed.FS

type DocEntry struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Content string `json:"content"`
}

func LoadAll() (changelog string, chapters []DocEntry) {
	entries, err := embeddedFS.ReadDir("files")
	if err != nil {
		return "", nil
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".md") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)

	for _, name := range names {
		if name == "00-design-interview.md" || name == "01-implementierungsplan.md" {
			continue
		}
		raw, rErr := embeddedFS.ReadFile("files/" + name)
		if rErr != nil {
			continue
		}
		text := string(raw)
		if name == "CHANGELOG.md" {
			changelog = text
			continue
		}
		title := strings.TrimSuffix(name, ".md")
		for _, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "# ") {
				title = strings.TrimSpace(strings.TrimPrefix(line, "# "))
				break
			}
		}
		chapters = append(chapters, DocEntry{
			ID:      name,
			Title:   title,
			Content: text,
		})
	}
	return changelog, chapters
}
