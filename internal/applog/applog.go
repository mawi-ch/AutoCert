package applog

import (
	"bytes"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const defaultCapacity = 2000

// Entry represents a single operational server log line captured in memory.
type Entry struct {
	Seq       int64     `json:"seq"`
	Timestamp time.Time `json:"timestamp"`
	Level     string    `json:"level"`     // info, warn, error
	Component string    `json:"component"` // e.g. Scheduler, Revocation, TLS, SQLite WAL, server
	Message   string    `json:"message"`
}

// Buffer is a thread-safe bounded ring buffer of operational server log entries.
type Buffer struct {
	mu      sync.RWMutex
	cap     int
	entries []Entry
	nextSeq int64
	partial bytes.Buffer
}

// New creates a new operational log ring buffer with the given capacity (default 2000).
func New(capacity int) *Buffer {
	if capacity <= 0 {
		capacity = defaultCapacity
	}
	return &Buffer{
		cap:     capacity,
		entries: make([]Entry, 0, min(capacity, 256)),
	}
}

// Writer returns an io.Writer suitable for log.SetOutput or io.MultiWriter.
func (b *Buffer) Writer() io.Writer {
	return writerFunc(func(p []byte) (int, error) {
		b.ingestBytes(p)
		return len(p), nil
	})
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// Record adds a structured operational log entry directly.
func (b *Buffer) Record(level, component, message string) Entry {
	level = strings.ToLower(strings.TrimSpace(level))
	if level != "warn" && level != "error" {
		level = "info"
	}
	component = strings.TrimSpace(component)
	if component == "" {
		component = "server"
	}
	entry := Entry{
		Timestamp: time.Now().UTC(),
		Level:     level,
		Component: component,
		Message:   redactSecrets(strings.TrimSpace(message)),
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.appendLocked(&entry)
	return entry
}

func (b *Buffer) appendLocked(e *Entry) {
	b.nextSeq++
	e.Seq = b.nextSeq
	if len(b.entries) >= b.cap {
		copy(b.entries, b.entries[1:])
		b.entries[len(b.entries)-1] = *e
		return
	}
	b.entries = append(b.entries, *e)
}

func (b *Buffer) ingestBytes(p []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.partial.Write(p)
	for {
		data := b.partial.Bytes()
		idx := bytes.IndexByte(data, '\n')
		if idx < 0 {
			// Guard against unbounded single-line writes without newline
			if b.partial.Len() > 16*1024 {
				line := strings.TrimRight(b.partial.String(), "\r")
				b.partial.Reset()
				if strings.TrimSpace(line) != "" {
					e := parseLogLine(line)
					b.appendLocked(&e)
				}
			}
			break
		}
		line := strings.TrimRight(string(data[:idx]), "\r")
		b.partial.Next(idx + 1)
		if strings.TrimSpace(line) == "" {
			continue
		}
		e := parseLogLine(line)
		b.appendLocked(&e)
	}
}

// Clear removes buffered log entries while keeping sequence numbers monotonic.
func (b *Buffer) Clear() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.entries = b.entries[:0]
	b.partial.Reset()
}

// List returns buffered entries newest-first, matching optional filters, plus known component names.
func (b *Buffer) List(level, component, query string, limit int) (entries []Entry, components []string, total int) {
	level = strings.ToLower(strings.TrimSpace(level))
	component = strings.TrimSpace(component)
	query = strings.ToLower(strings.TrimSpace(query))
	if limit <= 0 {
		limit = 200
	}
	if limit > b.cap {
		limit = b.cap
	}

	b.mu.RLock()
	defer b.mu.RUnlock()

	compSet := make(map[string]struct{})
	for _, e := range b.entries {
		compSet[e.Component] = struct{}{}
	}
	components = make([]string, 0, len(compSet))
	for c := range compSet {
		components = append(components, c)
	}
	sort.Strings(components)

	total = len(b.entries)
	entries = make([]Entry, 0, min(limit, len(b.entries)))
	for i := len(b.entries) - 1; i >= 0; i-- {
		e := b.entries[i]
		if level != "" && level != "all" && e.Level != level {
			continue
		}
		if component != "" && component != "all" && !strings.EqualFold(e.Component, component) {
			continue
		}
		if query != "" {
			if !strings.Contains(strings.ToLower(e.Message), query) && !strings.Contains(strings.ToLower(e.Component), query) {
				continue
			}
		}
		entries = append(entries, e)
		if len(entries) >= limit {
			break
		}
	}
	return entries, components, total
}

var (
	stdLogPrefixRe = regexp.MustCompile(`^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})\s+(.*)$`)
	compPrefixRe   = regexp.MustCompile(`^\[([A-Za-z0-9 _.-]{1,32})\]\s*(.*)$`)
	bearerRe       = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}`)
	kvSecretRe     = regexp.MustCompile(`(?i)\b(password|passphrase|secret|token|hmac|api_key)\s*=\s*([^\s,;]+)`)
)

func parseLogLine(line string) Entry {
	ts := time.Now().UTC()
	msg := strings.TrimSpace(line)
	if m := stdLogPrefixRe.FindStringSubmatch(msg); len(m) == 3 {
		if parsed, err := time.ParseInLocation("2006/01/02 15:04:05", m[1], time.Local); err == nil {
			ts = parsed.UTC()
		}
		msg = strings.TrimSpace(m[2])
	}
	component := "server"
	if m := compPrefixRe.FindStringSubmatch(msg); len(m) == 3 {
		component = strings.TrimSpace(m[1])
		msg = strings.TrimSpace(m[2])
	}
	msg = redactSecrets(msg)
	return Entry{
		Timestamp: ts,
		Level:     classifyLevel(msg),
		Component: component,
		Message:   msg,
	}
}

func classifyLevel(msg string) string {
	lower := strings.ToLower(msg)
	switch {
	case strings.Contains(lower, "error") || strings.Contains(lower, "failed") || strings.Contains(lower, "fatal") || strings.Contains(lower, "panic"):
		return "error"
	case strings.Contains(lower, "warn") || strings.Contains(lower, "retry") || strings.Contains(lower, "backoff") || strings.Contains(lower, "rejected") || strings.Contains(lower, "expired"):
		return "warn"
	default:
		return "info"
	}
}

func redactSecrets(s string) string {
	s = bearerRe.ReplaceAllString(s, "Bearer [REDACTED]")
	s = kvSecretRe.ReplaceAllString(s, "$1=[REDACTED]")
	return s
}

// ParseLimit parses an integer query limit safely within [1, maxLimit].
func ParseLimit(raw string, def, maxLimit int) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n <= 0 {
		return def
	}
	if n > maxLimit {
		return maxLimit
	}
	return n
}
