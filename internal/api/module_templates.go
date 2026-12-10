package api

import (
	"fmt"

	"github.com/mawi-ch/AutoCert/internal/acmeclient"
	"github.com/mawi-ch/AutoCert/internal/modules"
)

// Activated modules appear as additional templates in the forms for DNS providers and target systems, sorted
// into the form's categories by their module category.

var dnsModuleRegion = map[string]string{"ch_dach": "DACH", "global": "GLOBAL"}

func moduleDNSTemplates(lang string) []acmeclient.ProviderTemplate {
	var out []acmeclient.ProviderTemplate
	for _, m := range modules.Active(modules.KindDNS) {
		region := dnsModuleRegion[m.CategoryOrDefault()]
		if region == "" {
			region = "OTHER"
		}
		t := acmeclient.ProviderTemplate{Code: modules.Code(m.ID), Name: m.Name, Region: region, Mode: "native_api",
			Summary: modules.Text(m.Description, lang), Module: true}
		for _, f := range m.Fields {
			var defVal string
			if f.Default != nil {
				defVal = fmt.Sprint(f.Default)
			}
			t.Fields = append(t.Fields, acmeclient.ProviderField{
				Key:         f.Key,
				Label:       modules.Text(f.Label, lang),
				Placeholder: f.Placeholder,
				Type:        f.Type,
				Default:     defVal,
				Hint:        modules.Text(f.Hint, lang),
				Secret:      f.Secret,
				Required:    f.Required,
			})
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

// targetFormCategory maps a module category to a category of the target form.
func targetFormCategory(moduleCategory string) string {
	switch moduleCategory {
	case "cloud", "devops", "webserver":
		return "webserver_cloud"
	default:
		return "appliance"
	}
}

func moduleTargetTemplates(lang string) []targetTemplate {
	var out []targetTemplate
	for _, m := range modules.Active(modules.KindTarget) {
		cat := m.CategoryOrDefault()
		out = append(out, targetTemplate{Type: modules.Code(m.ID), Name: m.Name, Category: targetFormCategory(cat), Group: cat,
			DefaultMode: "direct", SupportsSiteRelay: true,
			Description: modules.Text(m.Description, lang), ConfigFields: moduleFieldSpecs(m.ConfigFields, lang),
			CredentialFields: moduleFieldSpecs(m.Fields, lang)})
	}
	return out
}
