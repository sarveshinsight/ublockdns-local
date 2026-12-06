package resolver

import (
	"database/sql"
	"sync"
	"time"

	"github.com/ugzv/ublockdnsclient/internal/db"
)

const (
	streamSubscriberBuf = 256
	recentRingLimit     = 512
)

// StreamHub fans out live LogEntry events to non-blocking SSE subscribers.
type StreamHub struct {
	mu          sync.RWMutex
	subscribers map[chan LogEntry]struct{}
	closed      bool
}

func NewStreamHub() *StreamHub {
	return &StreamHub{
		subscribers: make(map[chan LogEntry]struct{}),
	}
}

func (h *StreamHub) Subscribe() chan LogEntry {
	ch := make(chan LogEntry, streamSubscriberBuf)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		close(ch)
		return ch
	}
	h.subscribers[ch] = struct{}{}
	return ch
}

func (h *StreamHub) Unsubscribe(ch chan LogEntry) {
	if ch == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.subscribers[ch]; ok {
		delete(h.subscribers, ch)
		close(ch)
	}
}

func (h *StreamHub) Publish(entry LogEntry) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.closed {
		return
	}
	for ch := range h.subscribers {
		select {
		case ch <- entry:
		default:
			// Drop if subscriber cannot keep up; never block DNS handling.
		}
	}
}

func (h *StreamHub) CloseAll() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	h.closed = true
	for ch := range h.subscribers {
		delete(h.subscribers, ch)
		close(ch)
	}
}

func (s *Server) Subscribe() chan LogEntry {
	return s.hub.Subscribe()
}

func (s *Server) Unsubscribe(ch chan LogEntry) {
	s.hub.Unsubscribe(ch)
}

func (s *Server) appendRecentMem(entry LogEntry) {
	s.recentMu.Lock()
	defer s.recentMu.Unlock()
	s.recentBuf = append(s.recentBuf, entry)
	if len(s.recentBuf) > recentRingLimit {
		trim := len(s.recentBuf) - recentRingLimit
		copy(s.recentBuf, s.recentBuf[trim:])
		s.recentBuf = s.recentBuf[:recentRingLimit]
	}
}

func (s *Server) recentMemSince(afterID int64) []LogEntry {
	s.recentMu.RLock()
	defer s.recentMu.RUnlock()
	var out []LogEntry
	for _, item := range s.recentBuf {
		if item.ID > afterID {
			out = append(out, item)
		}
	}
	return out
}

// GetLogsSince returns log entries with id > afterID ordered ascending, up to limit.
func (s *Server) GetLogsSince(afterID int64, limit int) []LogEntry {
	if limit <= 0 {
		limit = 200
	}
	if limit > 5000 {
		limit = 5000
	}

	logs := make([]LogEntry, 0)
	maxReturnedID := afterID

	if conn := db.Conn(); conn != nil {
		rows, err := conn.Query(`
			SELECT id, timestamp_ms, client_ip, domain, type, rcode, action, speed, latency_ms, rule, list_id, cached, answer_count, time
			FROM query_logs
			WHERE id > ?
			ORDER BY id ASC
			LIMIT ?
		`, afterID, limit)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				entry, scanErr := scanLogEntryRow(rows)
				if scanErr != nil {
					continue
				}
				logs = append(logs, entry)
				if entry.ID > maxReturnedID {
					maxReturnedID = entry.ID
				}
			}
		}
	}

	if len(logs) < limit {
		for _, memEntry := range s.recentMemSince(maxReturnedID) {
			logs = append(logs, memEntry)
			if len(logs) >= limit {
				break
			}
		}
	}

	return logs
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanLogEntryRow(scanner rowScanner) (LogEntry, error) {
	var (
		id          sql.NullInt64
		tsMs        sql.NullInt64
		clientIP    sql.NullString
		domain      sql.NullString
		qtype       sql.NullString
		rcode       sql.NullString
		action      sql.NullString
		speed       sql.NullString
		latencyMs   sql.NullFloat64
		rule        sql.NullString
		listID      sql.NullInt64
		cached      sql.NullInt64
		answerCount sql.NullInt64
		rawTime     sql.NullString
	)

	if err := scanner.Scan(
		&id, &tsMs, &clientIP, &domain, &qtype, &rcode, &action, &speed,
		&latencyMs, &rule, &listID, &cached, &answerCount, &rawTime,
	); err != nil {
		return LogEntry{}, err
	}

	seen := rawTime.String
	ts := tsMs.Int64
	if ts > 0 {
		seen = time.UnixMilli(ts).UTC().Format(time.RFC3339)
	} else if seen != "" {
		if parsed, err := parseLegacyTimestamp(seen); err == nil {
			ts = parsed.UnixMilli()
			seen = parsed.UTC().Format(time.RFC3339)
		}
	}

	cip := clientIP.String
	if cip == "" {
		cip = "127.0.0.1"
	}
	rc := rcode.String
	if rc == "" {
		rc = "NOERROR"
	}

	return LogEntry{
		ID:          id.Int64,
		TimestampMs: ts,
		ClientIP:    cip,
		Domain:      domain.String,
		Type:        qtype.String,
		Rcode:       rc,
		Action:      action.String,
		Speed:       speed.String,
		LatencyMs:   latencyMs.Float64,
		Seen:        seen,
		Rule:        rule.String,
		ListID:      int(listID.Int64),
		Cached:      cached.Int64 != 0,
		AnswerCount: int(answerCount.Int64),
	}, nil
}

func parseLegacyTimestamp(raw string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, sql.ErrNoRows
}
