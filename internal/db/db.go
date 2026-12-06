package db

import (
	"database/sql"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"

	_ "modernc.org/sqlite"
)

var (
	DB      *sql.DB
	WriteMu sync.Mutex
	dbMu    sync.RWMutex
)

// Conn returns the active *sql.DB connection safely for concurrent callers.
func Conn() *sql.DB {
	dbMu.RLock()
	defer dbMu.RUnlock()
	return DB
}

// Close closes the active database connection if one is open.
func Close() error {
	WriteMu.Lock()
	defer WriteMu.Unlock()
	dbMu.Lock()
	conn := DB
	DB = nil
	dbMu.Unlock()
	if conn == nil {
		return nil
	}
	return conn.Close()
}

func InitDB(dataDir string) error {
	if err := os.MkdirAll(dataDir, 0755); err != nil {
		return fmt.Errorf("failed to create data directory: %w", err)
	}

	if Conn() != nil {
		_ = Close()
	}

	dbPath := filepath.Join(dataDir, "ublockdns.db")
	dsn := dbPath + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=cache_size(-20000)&_pragma=foreign_keys(ON)"

	opened, err := sql.Open("sqlite", dsn)
	if err != nil {
		return fmt.Errorf("failed to open database: %w", err)
	}

	opened.SetMaxOpenConns(8)
	opened.SetMaxIdleConns(4)

	if err := opened.Ping(); err != nil {
		_ = opened.Close()
		return fmt.Errorf("failed to ping database: %w", err)
	}

	// Ensure PRAGMAs are applied on the initial connection as well.
	if _, err := opened.Exec(`
		PRAGMA journal_mode = WAL;
		PRAGMA synchronous = NORMAL;
		PRAGMA busy_timeout = 5000;
		PRAGMA cache_size = -20000;
		PRAGMA foreign_keys = ON;
	`); err != nil {
		log.Printf("DB PRAGMA warning: %v", err)
	}

	schema := `
	CREATE TABLE IF NOT EXISTS query_logs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp_ms INTEGER NOT NULL DEFAULT 0,
		client_ip TEXT NOT NULL DEFAULT '127.0.0.1',
		domain TEXT NOT NULL,
		type TEXT NOT NULL,
		rcode TEXT NOT NULL DEFAULT 'NOERROR',
		action TEXT NOT NULL,
		speed TEXT NOT NULL DEFAULT '',
		latency_ms REAL NOT NULL DEFAULT 0,
		rule TEXT DEFAULT '',
		list_id INTEGER DEFAULT 0,
		cached INTEGER NOT NULL DEFAULT 0,
		answer_count INTEGER NOT NULL DEFAULT 0,
		time DATETIME DEFAULT CURRENT_TIMESTAMP
	);

	CREATE TABLE IF NOT EXISTS domain_history (
		domain TEXT PRIMARY KEY,
		count INTEGER DEFAULT 0,
		blocked_count INTEGER DEFAULT 0
	);

	CREATE TABLE IF NOT EXISTS time_history (
		bucket INTEGER PRIMARY KEY,
		queries INTEGER DEFAULT 0,
		blocked INTEGER DEFAULT 0
	);

	CREATE TABLE IF NOT EXISTS domain_time_history (
		domain TEXT,
		bucket INTEGER,
		queries INTEGER DEFAULT 0,
		blocked INTEGER DEFAULT 0,
		PRIMARY KEY(domain, bucket)
	);

	CREATE TABLE IF NOT EXISTS blocklist_domains (
		domain TEXT PRIMARY KEY,
		list_id INTEGER DEFAULT 0
	);

	CREATE TABLE IF NOT EXISTS app_state (
		key TEXT PRIMARY KEY,
		value TEXT
	);
	`

	if _, err := opened.Exec(schema); err != nil {
		_ = opened.Close()
		return fmt.Errorf("failed to initialize schema: %w", err)
	}

	if err := migrateSchema(opened); err != nil {
		_ = opened.Close()
		return fmt.Errorf("failed to migrate schema: %w", err)
	}

	dbMu.Lock()
	DB = opened
	dbMu.Unlock()
	log.Println("SQLite database initialized successfully.")
	return nil
}

func migrateSchema(conn *sql.DB) error {
	queryLogCols, err := tableColumns(conn, "query_logs")
	if err != nil {
		return err
	}

	type columnSpec struct {
		name string
		def  string
	}
	requiredQueryLogCols := []columnSpec{
		{name: "timestamp_ms", def: "INTEGER NOT NULL DEFAULT 0"},
		{name: "client_ip", def: "TEXT NOT NULL DEFAULT '127.0.0.1'"},
		{name: "domain", def: "TEXT NOT NULL DEFAULT ''"},
		{name: "type", def: "TEXT NOT NULL DEFAULT ''"},
		{name: "rcode", def: "TEXT NOT NULL DEFAULT 'NOERROR'"},
		{name: "action", def: "TEXT NOT NULL DEFAULT ''"},
		{name: "speed", def: "TEXT NOT NULL DEFAULT ''"},
		{name: "latency_ms", def: "REAL NOT NULL DEFAULT 0"},
		{name: "rule", def: "TEXT DEFAULT ''"},
		{name: "list_id", def: "INTEGER DEFAULT 0"},
		{name: "cached", def: "INTEGER NOT NULL DEFAULT 0"},
		{name: "answer_count", def: "INTEGER NOT NULL DEFAULT 0"},
		{name: "time", def: "DATETIME DEFAULT ''"},
	}

	for _, col := range requiredQueryLogCols {
		if !queryLogCols[col.name] {
			stmt := fmt.Sprintf("ALTER TABLE query_logs ADD COLUMN %s %s", col.name, col.def)
			if _, err := conn.Exec(stmt); err != nil {
				return fmt.Errorf("alter query_logs add %s: %w", col.name, err)
			}
		}
	}

	// Backfill timestamp_ms on migrated rows where only the legacy DATETIME column existed.
	if _, err := conn.Exec(`
		UPDATE query_logs
		SET timestamp_ms = CAST(strftime('%s', time) AS INTEGER) * 1000
		WHERE timestamp_ms = 0 AND time IS NOT NULL AND strftime('%s', time) IS NOT NULL
	`); err != nil {
		log.Printf("DB timestamp_ms backfill warning: %v", err)
	}

	if _, err := conn.Exec(`
		CREATE INDEX IF NOT EXISTS idx_query_logs_timestamp_ms ON query_logs(timestamp_ms);
		CREATE INDEX IF NOT EXISTS idx_query_logs_domain ON query_logs(domain);
	`); err != nil {
		return fmt.Errorf("create query_logs indexes: %w", err)
	}

	blocklistCols, err := tableColumns(conn, "blocklist_domains")
	if err != nil {
		return err
	}
	if !blocklistCols["list_id"] {
		if _, err := conn.Exec("ALTER TABLE blocklist_domains ADD COLUMN list_id INTEGER DEFAULT 0"); err != nil {
			return fmt.Errorf("alter blocklist_domains add list_id: %w", err)
		}
	}

	return nil
}

func tableColumns(conn *sql.DB, table string) (map[string]bool, error) {
	rows, err := conn.Query(fmt.Sprintf("PRAGMA table_info(%s)", table))
	if err != nil {
		return nil, fmt.Errorf("pragma table_info(%s): %w", table, err)
	}
	defer rows.Close()

	cols := make(map[string]bool)
	for rows.Next() {
		var cid int
		var name, colType string
		var notNull int
		var dfltValue sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dfltValue, &pk); err != nil {
			return nil, fmt.Errorf("scan table_info(%s): %w", table, err)
		}
		cols[name] = true
	}
	return cols, rows.Err()
}
