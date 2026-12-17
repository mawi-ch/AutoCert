package monitor

import (
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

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

	res, err := ProbeEndpoint(context.Background(), host, port, "https", "wrong.host.invalid", "")
	if err != nil {
		t.Fatalf("ProbeEndpoint fehlgeschlagen: %v", err)
	}
	if res.ObservedThumbprint == "" || res.ChainLength == 0 || res.ChainValid || res.HostnameValid {
		t.Fatalf("expected untrusted self-signed wrong.host.invalid cert to fail ChainValid/HostnameValid: %+v", res)
	}

	// Same endpoint with trusted root and matching SAN (127.0.0.1) MUST report ChainValid=true, HostnameValid=true, healthy
	srvPool := x509.NewCertPool()
	srvPool.AddCert(srv.Certificate())
	okRes, err := ProbeEndpointWithRoots(context.Background(), host, port, "https", "127.0.0.1", "", srvPool)
	if err != nil || !okRes.ChainValid || !okRes.HostnameValid || okRes.HealthState != "healthy" {
		t.Fatalf("expected verified probe with root pool to be healthy: err=%v res=%+v", err, okRes)
	}

	// check mismatch detection
	mismatchRes, err := ProbeEndpoint(context.Background(), host, port, "https", "example.com", "0000000000000000")
	if err != nil || mismatchRes.ThumbprintMatches || mismatchRes.HealthState != "critical" {
		t.Fatalf("Thumbprint-Abweichung wurde nicht als critical erkannt: %+v", mismatchRes)
	}

	// check PSA/ticket deduplication & auto-resolve
	kek := make([]byte, acrypto.KeySize)
	vault, _ := acrypto.NewConfigurableEnvelopeVault(kek, true)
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

func TestBuildMonitoringSummarySkipsRenewedCertificates(t *testing.T) {
	vault, err := acrypto.NewConfigurableEnvelopeVault(make([]byte, acrypto.KeySize), true)
	if err != nil {
		t.Fatalf("NewEnvelopeVault: %v", err)
	}
	repo, _ := store.NewRepository(vault, "")
	super := store.AccessScope{IsSuperAdmin: true, Actor: "test"}
	ten, _ := repo.CreateTenant(super, "mon", "Mon AG", "ops@mon.test")
	_ = repo.SaveCertificate(super, &store.Certificate{
		ID:          "old-renewed",
		TenantID:    ten.ID,
		Status:      "renewed",
		RenewedByID: "new-active",
		NotAfter:    time.Now().Add(-48 * time.Hour),
	})
	_ = repo.SaveCertificate(super, &store.Certificate{
		ID:       "new-active",
		TenantID: ten.ID,
		Status:   "issued",
		NotAfter: time.Now().Add(60 * 24 * time.Hour),
	})
	sum := BuildMonitoringSummary(repo, super)
	if sum.ExpiringCritical != 0 || sum.ExpiringWarning != 0 || sum.ValidCertificates != 1 || sum.MinDaysRemaining < 58 {
		t.Fatalf("renewed certificate polluted monitoring summary: %+v", sum)
	}
}

func TestExpiryThresholdsShortLived(t *testing.T) {
	now := time.Now()
	w90, c90 := ExpiryThresholds(now, now.Add(90*24*time.Hour))
	if w90 != 21*24*time.Hour || c90 != 7*24*time.Hour {
		t.Fatalf("90d thresholds unexpected: warn=%v crit=%v", w90, c90)
	}
	w47, c47 := ExpiryThresholds(now, now.Add(47*24*time.Hour))
	if w47 >= 16*24*time.Hour || w47 < 15*24*time.Hour || c47 != 7*24*time.Hour {
		t.Fatalf("47d thresholds unexpected: warn=%v crit=%v", w47, c47)
	}
	w6, c6 := ExpiryThresholds(now, now.Add(6*24*time.Hour))
	if w6 != 2*24*time.Hour || c6 != 24*time.Hour {
		t.Fatalf("6d thresholds unexpected: warn=%v crit=%v", w6, c6)
	}

	vault, _ := acrypto.NewConfigurableEnvelopeVault(make([]byte, acrypto.KeySize), true)
	repo, _ := store.NewRepository(vault, "")
	super := store.AccessScope{IsSuperAdmin: true, Actor: "test"}
	ten, _ := repo.CreateTenant(super, "short", "Short AG", "ops@short.test")
	_ = repo.SaveCertificate(super, &store.Certificate{
		ID:        "short-6d",
		TenantID:  ten.ID,
		Status:    "issued",
		NotBefore: now.Add(-12 * time.Hour),
		NotAfter:  now.Add(5*24*time.Hour + 12*time.Hour),
	})
	sum := BuildMonitoringSummary(repo, super)
	if sum.ValidCertificates != 1 || sum.ExpiringWarning != 0 || sum.ExpiringCritical != 0 {
		t.Fatalf("fresh 6d certificate should be valid under proportional thresholds, got %+v", sum)
	}
}
