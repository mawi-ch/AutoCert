package api

import (
	"regexp"
	"testing"

	"github.com/mawi-ch/AutoCert/internal/acmeclient"
)

// Deutsch erkennbar an Umlauten oder häufigen Wörtern; Produkt- und Feldnamen ("VDOM", "API Token") brauchen keinen Eintrag.
var looksGerman = regexp.MustCompile(`[äöüÄÖÜß]|\b(und|oder|der|die|das|den|dem|des|für|mit|nicht|ein|eine|auf|nur|aus|bei|von|zum|zur|wird|ist|Pfad|Benutzer|Benutzername|Passwort|Zertifikat|Dienst|Dienste|Zielsystem|Konto|Verwendung|Kundennummer|Zonen|Befehl|Objektname|erlauben|binden|anlegen|erstellen|setzen|Lokaler|Eigener)\b`)

func TestCatalogTextsHaveEnglish(t *testing.T) {
	var texts []string
	for _, tpl := range buildTargetTemplates() {
		texts = append(texts, tpl.Name, tpl.Description)
		for _, f := range append(tpl.ConfigFields, tpl.CredentialFields...) {
			texts = append(texts, f.Label, f.Hint, f.Placeholder)
			for _, o := range f.Options {
				texts = append(texts, o.Label)
			}
		}
	}
	for _, tpl := range acmeclient.GetProviderTemplates() {
		texts = append(texts, tpl.Name, tpl.Summary)
		texts = append(texts, tpl.PanelSteps...)
		for _, f := range tpl.Fields {
			texts = append(texts, f.Label, f.Placeholder)
		}
	}
	for _, s := range texts {
		if s != "" && looksGerman.MatchString(s) {
			if _, ok := catalogEN[s]; !ok {
				t.Errorf("ohne englische Übersetzung in catalogEN: %q", s)
			}
		}
	}
	// Einträge, die keinen Vorlagentext mehr treffen, sind veraltet.
	used := map[string]bool{}
	for _, s := range texts {
		used[s] = true
	}
	for k := range catalogEN {
		if !used[k] {
			t.Errorf("veralteter Eintrag in catalogEN: %q", k)
		}
	}
	if got := localizeTargetTemplates(buildTargetTemplates(), "en")[0].Description; looksGerman.MatchString(got) {
		t.Errorf("Englische Vorlage noch deutsch: %q", got)
	}
}
