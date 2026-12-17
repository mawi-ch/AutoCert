package acmeclient

import (
	"context"
	"fmt"
	"log"
	"sort"
	"strings"
)

// ProgressFunc receives the steps of an order or a DNS test (code for the translated UI texts, arguments).
type ProgressFunc func(code string, args map[string]string)

type progressKey struct{}

// WithProgress attaches a receiver for the order steps to the context; a receiver attached earlier keeps receiving them.
func WithProgress(ctx context.Context, fn ProgressFunc) context.Context {
	if prev, ok := ctx.Value(progressKey{}).(ProgressFunc); ok && prev != nil {
		next := fn
		fn = func(code string, args map[string]string) {
			prev(code, args)
			next(code, args)
		}
	}
	return context.WithValue(ctx, progressKey{}, fn)
}

// step writes an order step to the server log (without secrets) and reports it to an attached receiver.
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
