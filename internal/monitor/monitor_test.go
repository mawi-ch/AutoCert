package monitor

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/store"
)

func TestLiveTLSProbeAndIncidentDeduplication(t *testing.T) {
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

	// Mismatch-Erkennung prüfen
	mismatchRes, err := ProbeEndpoint(context.Background(), host, port, "https", "example.com", "0000000000000000")
	if err != nil || mismatchRes.ThumbprintMatches || mismatchRes.HealthState != "critical" {
		t.Fatalf("Thumbprint-Abweichung wurde nicht als critical erkannt: %+v", mismatchRes)
	}

	// PSA/Ticket Deduplizierung & Auto-Resolve prüfen
	kek := make([]byte, acrypto.KeySize)
	vault, _ := acrypto.NewEnvelopeVault(kek)
	repo, _ := store.NewRepository(vault, "")
	super := store.AccessScope{IsSuperAdmin: true, Actor: "test"}
	ten, _ := repo.CreateTenant(super, "t1", "Tenant 1", "ops@t1.ch")

	alerts := NewAlertDispatcher(repo)
	inc1, err := alerts.ReportProblem(context.Background(), super, ten.ID, "ep:fw01", "critical", "Zertifikat abgelaufen", "Port 443")
	if err != nil {
		t.Fatal(err)
	}
	inc2, err := alerts.ReportProblem(context.Background(), super, ten.ID, "ep:fw01", "critical", "Zertifikat abgelaufen", "Port 443 Check 2")
	if err != nil || inc1.ID != inc2.ID {
		t.Fatal("Incident-Deduplizierung fehlgeschlagen: Duplikat erzeugt!")
	}
	alerts.ReportRecovery(context.Background(), super, ten.ID, "ep:fw01")
	sum := BuildMonitoringSummary(repo, super)
	if sum.OpenIncidents != 0 {
		t.Fatalf("Incident hätte nach ReportRecovery geschlossen sein müssen, offen=%d", sum.OpenIncidents)
	}
}
