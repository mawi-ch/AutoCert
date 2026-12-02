package api

import "testing"

func TestMaskWebhookURL(t *testing.T) {
	raw := "https://example.webhook.office.com/webhookb2/abc-secret/IncomingWebhook/xyz"
	m := maskWebhookURL(raw)
	if m != "https://example.webhook.office.com/"+secretMask {
		t.Fatalf("unerwartet: %s", m)
	}
	if keepIfMasked(m, raw) != raw {
		t.Fatal("maskierter Wert muss den gespeicherten ersetzen")
	}
	if got := keepIfMasked("https://neu.example/hook", raw); got != "https://neu.example/hook" {
		t.Fatalf("neuer Wert wurde überschrieben: %s", got)
	}
}
