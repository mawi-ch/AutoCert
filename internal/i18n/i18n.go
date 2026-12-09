// Package i18n liefert serverseitig übersetzte Meldungen (Deutsch/Englisch) für API-Antworten.
//
// Meldungen werden über stabile Schlüssel (msg.<bereich>.<name>) referenziert; die Texte stehen in
// messages_de.go (Referenzsprache) und messages_en.go. Lokalisierbare Fehler tragen ihren Schlüssel
// durch alle Schichten (Error) und werden erst an der API-Grenze in die Sprache des Aufrufers
// (Header Accept-Language) übersetzt. Logs und Audit-Einträge bleiben Deutsch.
package i18n

import (
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
)

// Lang ist ein unterstützter Sprachcode.
type Lang string

const (
	DE      Lang = "de"
	EN      Lang = "en"
	Default      = DE
)

// catalogs enthält alle Sprachen; eine neue Sprache braucht eine Datei messages_<code>.go und einen Eintrag hier.
var catalogs = map[Lang]map[string]string{DE: de, EN: en}

// Supported listet die unterstützten Sprachen (Standardsprache zuerst, dann alphabetisch).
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

// Parse ermittelt aus einem Accept-Language-Header die bevorzugte unterstützte Sprache
// (erste passende Angabe; q-Werte werden nicht gewichtet, Browser sortieren bereits nach Präferenz).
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

// FromRequest liefert die Sprache des Aufrufers.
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

// T übersetzt einen Schlüssel und setzt die Argumente ein (fmt-Verben). Argumente vom Typ error werden
// ihrerseits in die Zielsprache übersetzt. Unbekannte Schlüssel fallen auf Deutsch, dann auf den Schlüssel zurück.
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

// Error ist ein lokalisierbarer Fehler. Error() liefert die deutsche Meldung (für Logs), Localize die Zielsprache.
type Error struct {
	Key   string
	Args  []any
	cause error
}

// New erzeugt einen lokalisierbaren Fehler.
func New(key string, args ...any) *Error { return &Error{Key: key, Args: args} }

// Wrap erzeugt einen lokalisierbaren Fehler, der eine Ursache umschliesst. Die Ursache ist das letzte Argument
// (der Meldungstext enthält dafür ein %s) und bleibt über errors.Unwrap erreichbar.
func Wrap(key string, cause error, args ...any) *Error {
	return &Error{Key: key, Args: append(append([]any{}, args...), cause), cause: cause}
}

func (e *Error) Error() string             { return T(Default, e.Key, e.Args...) }
func (e *Error) Unwrap() error             { return e.cause }
func (e *Error) Localize(lang Lang) string { return T(lang, e.Key, e.Args...) }

// Message liefert die Meldung eines beliebigen Fehlers in der Zielsprache. Lokalisierbare Fehler werden
// übersetzt, alle anderen unverändert ausgegeben (technische Details bleiben im Original).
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

// Key liefert den Schlüssel eines lokalisierbaren Fehlers ("" für andere Fehler).
func Key(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Key
	}
	return ""
}
