package store

import (
	"errors"
	"fmt"

	"github.com/mawi-ch/AutoCert/internal/i18n"
)

// I18nText is a stored, translatable text: message key (msg.…) with arguments.
// The arguments are strings so they are persisted losslessly (format verb %s in the catalog).
type I18nText struct {
	Key  string   `json:"key"`
	Args []string `json:"args,omitempty"`
}

// Text builds a translatable text.
func Text(key string, args ...string) I18nText {
	return I18nText{Key: key, Args: args}
}

// String returns the text in the language lang.
func (t I18nText) String(lang i18n.Lang) string {
	args := make([]any, len(t.Args))
	for i, a := range t.Args {
		args[i] = a
	}
	return i18n.T(lang, t.Key, args...)
}

// Localized returns a copy of the incident with title and details in the language lang.
// Older incidents without a key keep their stored text.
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

// ErrText keeps a localizable error translatable; any other error is stored as technical text under msg.alert.error.
func ErrText(err error) I18nText {
	var e *i18n.Error
	if errors.As(err, &e) {
		args := make([]string, len(e.Args))
		for i, a := range e.Args {
			args[i] = fmt.Sprint(a)
		}
		return Text(e.Key, args...)
	}
	return Text("msg.alert.error", err.Error())
}
