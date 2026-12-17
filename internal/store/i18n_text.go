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
func ErrText(err error) I18nText { return errText(err, "msg.alert.error") }

// StatusText is ErrText for a status line: technical errors are stored as they are, without an "Error:" prefix.
func StatusText(err error) I18nText { return errText(err, "msg.deploy.raw") }

func errText(err error, rawKey string) I18nText {
	var e *i18n.Error
	if errors.As(err, &e) {
		return MessageText(e.Key, e.Args, "")
	}
	return Text(rawKey, err.Error())
}

// MessageText stores a message key with its arguments; without a key the raw text is kept as it is.
func MessageText(key string, args []any, raw string) I18nText {
	if key == "" {
		return Text("msg.deploy.raw", raw)
	}
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = fmt.Sprint(a)
	}
	return Text(key, out...)
}

// Localized returns a copy of the target with its last deployment message in the language lang.
func (t *Target) Localized(lang i18n.Lang) *Target {
	cp := *t
	if t.LastDeployText != nil {
		cp.LastDeployMessage = t.LastDeployText.String(lang)
	}
	cp.LastDeployText = nil
	return &cp
}

// Localized returns a copy of the publisher with its last publication message in the language lang.
func (p *CRLPublisher) Localized(lang i18n.Lang) *CRLPublisher {
	cp := *p
	if p.LastText != nil {
		cp.LastMessage = p.LastText.String(lang)
	}
	cp.LastText = nil
	return &cp
}
