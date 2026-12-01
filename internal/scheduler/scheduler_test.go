package scheduler

import (
	"context"
	"testing"
	"time"

	"github.com/mawi-ch/AutoCert/internal/audit"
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
