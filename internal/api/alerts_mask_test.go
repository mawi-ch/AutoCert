package api

import "testing"

func TestMaskWebhookURL(t *testing.T) {
	raw := "https://example.webhook.office.com/webhookb2/abc-secret/IncomingWebhook/xyz"
	m := maskWebhookURL(raw)
	if m != "https://example.webhook.office.com/"+secretMask {
		t.Fatalf("unexpected: %s", m)
	}
	if keepIfMasked(m, raw) != raw {
		t.Fatal("a masked value must be replaced by the stored one")
	}
	if got := keepIfMasked("https://neu.example/hook", raw); got != "https://neu.example/hook" {
		t.Fatalf("the new value was overwritten: %s", got)
	}
}
