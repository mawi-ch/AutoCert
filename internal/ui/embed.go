package ui

import (
	"embed"
	"io/fs"
	"net/http"
	"strings"
)

//go:embed dist/*
var embeddedDist embed.FS

// Handler liefert die eingebettete Single-Page-Web-Applikation ohne externe Laufzeitabhängigkeiten aus.
func Handler() http.Handler {
	sub, err := fs.Sub(embeddedDist, "dist")
	if err != nil {
		panic(err)
	}
	fileServer := http.FileServer(http.FS(sub))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			http.NotFound(w, r)
			return
		}
		if r.URL.Path == "/" || (!strings.Contains(r.URL.Path, ".")) {
			r.URL.Path = "/"
		}
		fileServer.ServeHTTP(w, r)
	})
}
