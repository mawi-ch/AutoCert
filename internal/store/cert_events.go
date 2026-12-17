package store

import (
	"context"
	"log"
	"sort"
	"strings"
	"sync"
	"time"
)

// CertEvent is one entry of a certificate's timeline: order steps, renewals, deployments, revocation.
// Codes are machine keys the UI translates; args never carry secrets.
type CertEvent struct {
	At     time.Time         `json:"at"`
	CertID string            `json:"cert_id"`
	Code   string            `json:"code"`
	Args   map[string]string `json:"args,omitempty"`
}

// StoredCertEvent is an event with its keys, as written to and read from backups.
type StoredCertEvent struct {
	TenantID  string `json:"tenant_id"`
	LineageID string `json:"lineage_id"`
	CertEvent
}

// certEventsPerLineage caps the timeline of a certificate together with all its renewals.
const certEventsPerLineage = 500

// CertEventStore keeps the timelines outside the state document (no rewrite of the state per event).
// A lineage is a certificate and all certificates that replaced it, keyed by the first one's ID.
type CertEventStore interface {
	AppendCertEvent(ctx context.Context, tenantID, lineageID string, ev CertEvent) error
	ListCertEvents(ctx context.Context, tenantID, lineageID string, limit int) ([]CertEvent, error)
	// ExportCertEvents returns all events, oldest first (backups).
	ExportCertEvents(ctx context.Context) ([]StoredCertEvent, error)
}

// memCertEvents is the timeline store without a backend (unit tests, file mode); it is lost on restart.
type memCertEvents struct {
	mu     sync.Mutex
	events map[string][]CertEvent // tenantID|lineageID -> oldest first
}

func (m *memCertEvents) AppendCertEvent(_ context.Context, tenantID, lineageID string, ev CertEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.events == nil {
		m.events = map[string][]CertEvent{}
	}
	k := tenantID + "|" + lineageID
	list := append(m.events[k], ev)
	if len(list) > certEventsPerLineage {
		list = list[len(list)-certEventsPerLineage:]
	}
	m.events[k] = list
	return nil
}

func (m *memCertEvents) ListCertEvents(_ context.Context, tenantID, lineageID string, limit int) ([]CertEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	list := m.events[tenantID+"|"+lineageID]
	out := make([]CertEvent, 0, min(limit, len(list)))
	for i := len(list) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, list[i])
	}
	return out, nil
}

// lineageLocked returns the ID of the first certificate in certID's renewal chain.
func (r *Repository) lineageLocked(certID string) string {
	id := certID
	for range 1000 { // bound against a corrupt cycle
		c, ok := r.state.Certificates[id]
		if !ok || c.ReplacesCertID == "" {
			break
		}
		id = c.ReplacesCertID
	}
	return id
}

// RecordCertEvent appends an event to the timeline of certID. A failure is only logged: the timeline is diagnostics.
func (r *Repository) RecordCertEvent(tenantID, certID, code string, args map[string]string) {
	r.mu.RLock()
	lineage, events := r.lineageLocked(certID), r.events
	r.mu.RUnlock()
	appendCertEvent(events, tenantID, lineage, CertEvent{CertID: certID, Code: code, Args: args})
}

// recordCertEventLocked is RecordCertEvent for callers that hold r.mu.
func (r *Repository) recordCertEventLocked(tenantID, certID, code string, args map[string]string) {
	appendCertEvent(r.events, tenantID, r.lineageLocked(certID), CertEvent{CertID: certID, Code: code, Args: args})
}

func appendCertEvent(events CertEventStore, tenantID, lineage string, ev CertEvent) {
	ev.At = time.Now().UTC()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := events.AppendCertEvent(ctx, tenantID, lineage, ev); err != nil {
		log.Printf("[store] certificate event %s for %s not stored: %v", ev.Code, ev.CertID, err)
	}
}

// ListCertEvents returns the newest events of the certificate's lineage (all its renewals), newest first.
func (r *Repository) ListCertEvents(ctx context.Context, scope AccessScope, certID string, limit int) ([]CertEvent, error) {
	c, err := r.GetCertificate(scope, certID)
	if err != nil {
		return nil, err
	}
	r.mu.RLock()
	lineage, events := r.lineageLocked(certID), r.events
	r.mu.RUnlock()
	if limit <= 0 || limit > certEventsPerLineage {
		limit = certEventsPerLineage
	}
	return events.ListCertEvents(ctx, c.TenantID, lineage, limit)
}

func (m *memCertEvents) ExportCertEvents(_ context.Context) ([]StoredCertEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []StoredCertEvent{}
	for k, list := range m.events {
		tenantID, lineageID, _ := strings.Cut(k, "|")
		for _, ev := range list {
			out = append(out, StoredCertEvent{TenantID: tenantID, LineageID: lineageID, CertEvent: ev})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].At.Before(out[j].At) })
	return out, nil
}

// ExportCertEvents returns all timelines for a backup, oldest first.
func (r *Repository) ExportCertEvents(ctx context.Context) ([]StoredCertEvent, error) {
	r.mu.RLock()
	events := r.events
	r.mu.RUnlock()
	return events.ExportCertEvents(ctx)
}

// ImportCertEvents restores timelines from a backup in their original order and with their original times.
// Only intended for offline restore into an empty data directory.
func (r *Repository) ImportCertEvents(ctx context.Context, list []StoredCertEvent) error {
	r.mu.RLock()
	events := r.events
	r.mu.RUnlock()
	for _, ev := range list {
		if ev.TenantID == "" || ev.LineageID == "" {
			continue
		}
		if err := events.AppendCertEvent(ctx, ev.TenantID, ev.LineageID, ev.CertEvent); err != nil {
			return err
		}
	}
	return nil
}
