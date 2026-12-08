package acmeclient

import (
	"context"
	"fmt"
	"log"
	"sort"
	"strings"
)

// ProgressFunc empfängt die Schritte einer Bestellung oder eines DNS-Tests (Code für die übersetzten UI-Texte, Argumente).
type ProgressFunc func(code string, args map[string]string)

type progressKey struct{}

// WithProgress hängt einen Empfänger für die Bestellschritte an den Kontext.
func WithProgress(ctx context.Context, fn ProgressFunc) context.Context {
	return context.WithValue(ctx, progressKey{}, fn)
}

// step schreibt einen Bestellschritt ins Server-Log (ohne Geheimnisse) und meldet ihn an einen angehängten Empfänger.
func step(ctx context.Context, subject, code string, args map[string]string) {
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%s", k, args[k]))
	}
	log.Printf("[ACME] %s: %s %s", subject, code, strings.Join(parts, " "))
	if fn, ok := ctx.Value(progressKey{}).(ProgressFunc); ok && fn != nil {
		fn(code, args)
	}
}
