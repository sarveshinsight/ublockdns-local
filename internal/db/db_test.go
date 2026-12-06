package db

import (
	"database/sql"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

func TestInitDBFreshAndPRAGMAs(t *testing.T) {
	dir := t.TempDir()
	if err := InitDB(dir); err != nil {
		t.Fatalf("InitDB failed: %v", err)
	}
	defer Close()

	var journalMode string
	if err := DB.QueryRow("PRAGMA journal_mode").Scan(&journalMode); err != nil {
		t.Fatalf("PRAGMA journal_mode failed: %v", err)
	}
	if journalMode != "wal" {
		t.Fatalf("expected WAL journal_mode, got %q", journalMode)
	}

	var fk int
	if err := DB.QueryRow("PRAGMA foreign_keys").Scan(&fk); err != nil {
		t.Fatalf("PRAGMA foreign_keys failed: %v", err)
	}
	if fk != 1 {
		t.Fatalf("expected foreign_keys=1, got %d", fk)
	}

	cols, err := tableColumns(DB, "query_logs")
	if err != nil {
		t.Fatalf("tableColumns query_logs failed: %v", err)
	}
	for _, want := range []string{
		"id", "timestamp_ms", "client_ip", "domain", "type", "rcode",
		"action", "speed", "latency_ms", "rule", "list_id", "cached",
		"answer_count", "time",
	} {
		if !cols[want] {
			t.Fatalf("missing expected column %q in query_logs", want)
		}
	}

	blCols, err := tableColumns(DB, "blocklist_domains")
	if err != nil {
		t.Fatalf("tableColumns blocklist_domains failed: %v", err)
	}
	if !blCols["domain"] || !blCols["list_id"] {
		t.Fatalf("unexpected blocklist_domains columns: %+v", blCols)
	}

	appCols, err := tableColumns(DB, "app_state")
	if err != nil {
		t.Fatalf("tableColumns app_state failed: %v", err)
	}
	if !appCols["key"] || !appCols["value"] {
		t.Fatalf("unexpected app_state columns: %+v", appCols)
	}

	var idxCount int
	if err := DB.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND tbl_name='query_logs' AND name IN ('idx_query_logs_timestamp_ms','idx_query_logs_domain')").Scan(&idxCount); err != nil {
		t.Fatalf("check indexes failed: %v", err)
	}
	if idxCount != 2 {
		t.Fatalf("expected 2 indexes on query_logs, got %d", idxCount)
	}
}

func TestInitDBIdempotentMigrationFromLegacySchema(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "ublockdns.db")

	legacy, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open legacy db: %v", err)
	}
	_, err = legacy.Exec(`
		CREATE TABLE query_logs (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			domain TEXT,
			type TEXT,
			action TEXT,
			speed TEXT,
			rule TEXT,
			list_id INTEGER,
			time DATETIME DEFAULT CURRENT_TIMESTAMP
		);
		INSERT INTO query_logs (domain, type, action, speed, rule, list_id, time)
		VALUES ('ads.example.com', 'A', 'BLOCKED', '1ms', 'Blocklist: ads.example.com', 2, '2026-01-01 00:00:00');

		CREATE TABLE blocklist_domains (
			domain TEXT PRIMARY KEY
		);
		INSERT INTO blocklist_domains (domain) VALUES ('ads.example.com');
	`)
	if err != nil {
		legacy.Close()
		t.Fatalf("seed legacy db: %v", err)
	}
	legacy.Close()

	// Run InitDB twice to prove idempotency.
	if err := InitDB(dir); err != nil {
		t.Fatalf("first InitDB migration failed: %v", err)
	}
	if err := InitDB(dir); err != nil {
		t.Fatalf("second InitDB migration failed: %v", err)
	}
	defer Close()

	var domain, rcode, clientIP string
	var tsMs int64
	if err := DB.QueryRow("SELECT domain, rcode, client_ip, timestamp_ms FROM query_logs WHERE id = 1").Scan(&domain, &rcode, &clientIP, &tsMs); err != nil {
		t.Fatalf("query migrated row failed: %v", err)
	}
	if domain != "ads.example.com" || rcode != "NOERROR" || clientIP != "127.0.0.1" || tsMs <= 0 {
		t.Fatalf("unexpected migrated row values: domain=%q rcode=%q clientIP=%q tsMs=%d", domain, rcode, clientIP, tsMs)
	}

	var listID int
	if err := DB.QueryRow("SELECT list_id FROM blocklist_domains WHERE domain = 'ads.example.com'").Scan(&listID); err != nil {
		t.Fatalf("query migrated blocklist_domains failed: %v", err)
	}
	if listID != 0 {
		t.Fatalf("expected default list_id 0, got %d", listID)
	}
}
