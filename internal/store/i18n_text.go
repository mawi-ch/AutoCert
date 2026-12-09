package store

import "github.com/mawi-ch/AutoCert/internal/i18n"

// I18nText ist ein gespeicherter, übersetzbarer Text: Meldungsschlüssel (msg.…) mit Argumenten.
// Die Argumente sind Strings, damit sie verlustfrei persistiert werden (Formatverb %s im Katalog).
type I18nText struct {
	Key  string   `json:"key"`
	Args []string `json:"args,omitempty"`
}

// Text baut einen übersetzbaren Text.
func Text(key string, args ...string) I18nText {
	return I18nText{Key: key, Args: args}
}

// String liefert den Text in der Sprache lang.
func (t I18nText) String(lang i18n.Lang) string {
	args := make([]any, len(t.Args))
	for i, a := range t.Args {
		args[i] = a
	}
	return i18n.T(lang, t.Key, args...)
}

// Localized liefert eine Kopie des Incidents mit Titel und Details in der Sprache lang.
// Ältere Incidents ohne Schlüssel behalten ihren gespeicherten Text.
func (inc *Incident) Localized(lang i18n.Lang) *Incident {
	cp := *inc
	if inc.TitleText != nil {
		cp.Title = inc.TitleText.String(lang)
	}
	if inc.DetailsText != nil {
		cp.Details = inc.DetailsText.String(lang)
	}
	cp.TitleText, cp.DetailsText = nil, nil
	return &cp
}
