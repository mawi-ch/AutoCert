package api

import (
	"github.com/mawi-ch/AutoCert/internal/acmeclient"
	"github.com/mawi-ch/AutoCert/internal/modules"
)

// Aktivierte Module erscheinen als zusätzliche Vorlagen in den Formularen für DNS-Provider und Zielsysteme.

func moduleDNSTemplates(lang string) []acmeclient.ProviderTemplate {
	var out []acmeclient.ProviderTemplate
	for _, m := range modules.Active(modules.KindDNS) {
		t := acmeclient.ProviderTemplate{Code: modules.Code(m.ID), Name: m.Name, Region: "MODULE", Mode: "native_api",
			Summary: modules.Text(m.Description, lang)}
		for _, f := range m.Fields {
			t.Fields = append(t.Fields, acmeclient.ProviderField{Key: f.Key, Label: modules.Text(f.Label, lang),
				Placeholder: f.Placeholder, Secret: f.Secret, Required: f.Required})
		}
		out = append(out, t)
	}
	return out
}

func moduleFieldSpecs(fields []modules.Field, lang string) []targetFieldSpec {
	out := []targetFieldSpec{}
	for _, f := range fields {
		typ := f.Type
		if typ == "" {
			typ = "text"
		}
		if f.Secret {
			typ = "password"
		}
		out = append(out, targetFieldSpec{Key: f.Key, Label: modules.Text(f.Label, lang), InputType: typ, Required: f.Required,
			DefaultVal: f.Default, Placeholder: f.Placeholder, Hint: modules.Text(f.Hint, lang)})
	}
	return out
}

func moduleTargetTemplates(lang string) []targetTemplate {
	var out []targetTemplate
	for _, m := range modules.Active(modules.KindTarget) {
		// shortcut: nur Direktmodus – der Agent kennt Module nicht; Site-Relay braucht dort einen Modul-Abgleich.
		out = append(out, targetTemplate{Type: modules.Code(m.ID), Name: m.Name, Category: "module", DefaultMode: "direct",
			Description: modules.Text(m.Description, lang), ConfigFields: moduleFieldSpecs(m.ConfigFields, lang),
			CredentialFields: moduleFieldSpecs(m.Fields, lang)})
	}
	return out
}
