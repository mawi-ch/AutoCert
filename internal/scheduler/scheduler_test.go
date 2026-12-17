package scheduler

import (
	"context"
	"testing"
	"time"

	"github.com/mawi-ch/AutoCert/internal/acmeclient"
	"github.com/mawi-ch/AutoCert/internal/audit"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/monitor"
	"github.com/mawi-ch/AutoCert/internal/store"
)

func TestSchedulerRunOnce(t *testing.T) {
	repo, err := store.NewRepository(nil, "")
	if err != nil {
		t.Fatalf("NewRepository: %v", err)
	}
	auditLog := audit.NewLogger("", "")
	alerts := monitor.NewAlertDispatcher(repo)
	svc := NewService(repo, nil, nil, nil, nil, alerts, auditLog, 10*time.Minute)

	st := svc.RunOnce(context.Background())
	if st.RunCount != 1 {
		t.Fatalf("erwartete RunCount=1, bekam %d", st.RunCount)
	}
	if st.LastRunAt.IsZero() {
		t.Fatalf("erwartete gesetztes LastRunAt")
	}
	if !st.Enabled || st.IntervalMinutes != 10 {
		t.Fatalf("unerwarteter Scheduler-Status: %+v", st)
	}
}

func TestRenewalBackoffAndARIWindow(t *testing.T) {
	if got := renewalBackoff(1, context.DeadlineExceeded); got != 15*time.Minute {
		t.Fatalf("failCount 1 = %v, want 15m", got)
	}
	if got := renewalBackoff(2, context.DeadlineExceeded); got != time.Hour {
		t.Fatalf("failCount 2 = %v, want 1h", got)
	}
	if got := renewalBackoff(3, context.DeadlineExceeded); got != 4*time.Hour {
		t.Fatalf("failCount 3 = %v, want 4h", got)
	}
	if got := renewalBackoff(5, context.DeadlineExceeded); got != 12*time.Hour {
		t.Fatalf("failCount 5 = %v, want 12h", got)
	}
	rlErr := &acmeclient.RateLimitError{StatusCode: 429, RetryAfter: 6 * time.Hour}
	if got := renewalBackoff(1, rlErr); got != 6*time.Hour {
		t.Fatalf("RateLimitError override = %v, want 6h", got)
	}

	now := time.Now().UTC()
	if ariShouldRenew("cert-a", now.Add(time.Hour), now.Add(2*time.Hour), now) {
		t.Fatal("ariShouldRenew should be false before window start")
	}
	if !ariShouldRenew("cert-a", now.Add(-2*time.Hour), now.Add(-time.Minute), now) {
		t.Fatal("ariShouldRenew should be true at/after window end")
	}

	// Verify runCertLifecycle skips certs whose NextRenewalAttemptAt is still in the future.
	vault, _ := acrypto.NewConfigurableEnvelopeVault(make([]byte, acrypto.KeySize), true)
	repo, err := store.NewRepository(vault, "")
	if err != nil {
		t.Fatalf("NewRepository: %v", err)
	}
	super := store.AccessScope{IsSuperAdmin: true, Actor: "test"}
	ten, _ := repo.CreateTenant(super, "sched", "Sched AG", "ops@sched.test")
	futureAttempt := now.Add(2 * time.Hour)
	_ = repo.SaveCertificate(super, &store.Certificate{
		ID:                   "backed-off",
		TenantID:             ten.ID,
		CommonName:           "backoff.example",
		SourceType:           "public_acme",
		ACMEAccountID:        "acc-1",
		DNSProviderID:        "dp-1",
		Status:               "issued",
		NotBefore:            now.Add(-80 * 24 * time.Hour),
		NotAfter:             now.Add(5 * 24 * time.Hour),
		RenewalFailCount:     2,
		NextRenewalAttemptAt: &futureAttempt,
	})
	svc := NewService(repo, nil, nil, nil, nil, nil, audit.NewLogger("", ""), 15*time.Minute)
	svc.acme = &acmeclient.Manager{}
	if renewed, _ := svc.runCertLifecycle(context.Background(), super); renewed != 0 {
		t.Fatalf("expected 0 renewals during backoff, got %d", renewed)
	}
}
