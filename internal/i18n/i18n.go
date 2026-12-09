// Package i18n provides server-side translated messages for API responses.
//
// Messages are referenced by stable keys (msg.<area>.<name>); the texts live in
// messages_de.go (reference language) and messages_<code>.go per further language. Localizable errors carry
// their key through all layers (Error) and are only translated into the caller's language
// (Accept-Language header) at the API boundary. Logs and audit entries are English and not translated.
package i18n

import (
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
)

// Lang is a supported language code.
type Lang string

const (
	DE      Lang = "de"
	EN      Lang = "en"
	Default      = DE
)

// catalogs contains all languages; a new language needs a file messages_<code>.go and an entry here.
var catalogs = map[Lang]map[string]string{DE: de, EN: en}

// Supported lists the supported languages (default language first, then alphabetical).
func Supported() []Lang {
	out := []Lang{Default}
	for l := range catalogs {
		if l != Default {
			out = append(out, l)
		}
	}
	sort.Slice(out[1:], func(i, j int) bool { return out[1+i] < out[1+j] })
	return out
}

// Parse determines the preferred supported language from an Accept-Language header
// (first matching entry; q values are not weighted, browsers already sort by preference).
func Parse(header string) Lang {
	for _, part := range strings.Split(header, ",") {
		tag := strings.ToLower(strings.TrimSpace(strings.SplitN(part, ";", 2)[0]))
		for _, l := range Supported() {
			if tag == string(l) || strings.HasPrefix(tag, string(l)+"-") || strings.HasPrefix(tag, string(l)+"_") {
				return l
			}
		}
	}
	return Default
}

// FromRequest returns the caller's language.
func FromRequest(r *http.Request) Lang {
	if r == nil {
		return Default
	}
	return Parse(r.Header.Get("Accept-Language"))
}

func lookup(lang Lang, key string) (string, bool) {
	if m, ok := catalogs[lang]; ok {
		if s, ok := m[key]; ok {
			return s, true
		}
	}
	return "", false
}

// T translates a key and inserts the arguments (fmt verbs). Arguments of type error are
// translated into the target language as well. Unknown keys fall back to the default language, then to the key.
func T(lang Lang, key string, args ...any) string {
	msg, ok := lookup(lang, key)
	if !ok {
		if msg, ok = lookup(Default, key); !ok {
			return key
		}
	}
	if len(args) == 0 || !strings.Contains(msg, "%") {
		return msg
	}
	conv := make([]any, len(args))
	for i, a := range args {
		if err, isErr := a.(error); isErr {
			conv[i] = Message(lang, err)
		} else {
			conv[i] = a
		}
	}
	return fmt.Sprintf(msg, conv...)
}

// Error is a localizable error. Error() returns the default-language message (for logs), Localize the target language.
type Error struct {
	Key   string
	Args  []any
	cause error
}

// New creates a localizable error.
func New(key string, args ...any) *Error { return &Error{Key: key, Args: args} }

// Wrap creates a localizable error that wraps a cause. The cause is the last argument
// (the message text contains a %s for it) and stays reachable via errors.Unwrap.
func Wrap(key string, cause error, args ...any) *Error {
	return &Error{Key: key, Args: append(append([]any{}, args...), cause), cause: cause}
}

func (e *Error) Error() string             { return T(Default, e.Key, e.Args...) }
func (e *Error) Unwrap() error             { return e.cause }
func (e *Error) Localize(lang Lang) string { return T(lang, e.Key, e.Args...) }

// Message returns the message of any error in the target language. Localizable errors are
// translated, all others are output unchanged (technical details stay in the original).
func Message(lang Lang, err error) string {
	if err == nil {
		return ""
	}
	var e *Error
	if errors.As(err, &e) {
		return e.Localize(lang)
	}
	return err.Error()
}

// Key returns the key of a localizable error ("" for other errors).
func Key(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Key
	}
	return ""
}
