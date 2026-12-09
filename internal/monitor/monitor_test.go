package monitor

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/netguard"
	"github.com/mawi-ch/AutoCert/internal/store"
)

func TestLiveTLSProbeAndIncidentDeduplication(t *testing.T) {
	netguard.AllowLoopbackForTesting(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	host, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	res, err := ProbeEndpoint(context.Background(), host, port, "https", "example.com", "")
	if err != nil {
		t.Fatalf("ProbeEndpoint fehlgeschlagen: %v", err)
	}
	if res.ObservedThumbprint == "" || res.ChainLength == 0 {
		t.Fatalf("unerwartetes ProbeResult: %+v", res)
	}

	// check mismatch detection
	mismatchRes, err := ProbeEndpoint(context.Background(), host, port, "https", "example.com", "0000000000000000")
	if err != nil || mismatchRes.ThumbprintMatches || mismatchRes.HealthState != "critical" {
		t.Fatalf("Thumbprint-Abweichung wurde nicht als critical erkannt: %+v", mismatchRes)
	}

	// check PSA/ticket deduplication & auto-resolve
	kek := make([]byte, acrypto.KeySize)
	vault, _ := acrypto.NewEnvelopeVault(kek)
	repo, _ := store.NewRepository(vault, "")
	super := store.AccessScope{IsSuperAdmin: true, Actor: "test"}
	ten, _ := repo.CreateTenant(super, "t1", "Tenant 1", "ops@t1.ch")

	alerts := NewAlertDispatcher(repo)
	inc1, err := alerts.ReportProblem(context.Background(), super, ten.ID, "ep:fw01", "critical", store.Text("msg.alert.cert_expiring", "fw01"), store.Text("msg.alert.error", "Port 443"))
	if err != nil {
		t.Fatal(err)
	}
	inc2, err := alerts.ReportProblem(context.Background(), super, ten.ID, "ep:fw01", "critical", store.Text("msg.alert.cert_expiring", "fw01"), store.Text("msg.alert.error", "Port 443 Check 2"))
	if err != nil || inc1.ID != inc2.ID {
		t.Fatal("Incident-Deduplizierung fehlgeschlagen: Duplikat erzeugt!")
	}
	alerts.ReportRecovery(context.Background(), super, ten.ID, "ep:fw01")
	sum := BuildMonitoringSummary(repo, super)
	if sum.OpenIncidents != 0 {
		t.Fatalf("Incident hätte nach ReportRecovery geschlossen sein müssen, offen=%d", sum.OpenIncidents)
	}
}

func TestAlertChannelTest(t *testing.T) {
	netguard.AllowLoopbackForTesting(t)
	status := http.StatusOK
	var got int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got++
		w.WriteHeader(status)
	}))
	defer srv.Close()
	repo, _ := store.NewRepository(nil, "")
	super := store.AccessScope{IsSuperAdmin: true, Actor: "test"}
	if err := repo.SaveAlertConfig(super, &store.AlertChannelConfig{TenantID: "t1", TeamsWebhookURL: srv.URL}); err != nil {
		t.Fatal(err)
	}
	a := NewAlertDispatcher(repo)
	inc := &store.Incident{TenantID: "t1", Title: "Test", Severity: "info"}
	if err := a.SendTest(context.Background(), "teams", inc); err != nil || got != 1 {
		t.Fatalf("Teams-Test: err=%v Aufrufe=%d", err, got)
	}
	status = http.StatusInternalServerError
	if err := a.SendTest(context.Background(), "teams", inc); err == nil {
		t.Fatal("HTTP 500 vom Webhook muss als Fehler gemeldet werden")
	}
	if err := a.SendTest(context.Background(), "smtp", inc); err != ErrChannelNotConfigured {
		t.Fatalf("SMTP nicht eingerichtet: %v", err)
	}
}
