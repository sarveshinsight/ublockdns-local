package filtering

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"

	"github.com/AdguardTeam/urlfilter"
	"github.com/AdguardTeam/urlfilter/filterlist"
	"github.com/AdguardTeam/urlfilter/rules"
	bloom "github.com/bits-and-blooms/bloom/v3"
	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/ugzv/ublockdnsclient/internal/config"
	"github.com/ugzv/ublockdnsclient/internal/db"
)

const (
	bloomCacheMagic = "UBLM0001"
	stagingBatchSz  = 50000
)

var engineBuildMu sync.Mutex

type ActiveList struct {
	Path   string
	ListID int
	URL    string
}

type cacheEntry struct {
	blocked bool
	rule    string
	listID  int
}

type Engine struct {
	customEngine *urlfilter.DNSEngine
	bloomFilter  *bloom.BloomFilter
	lruCache     *lru.Cache[string, cacheEntry]
}

// RouteActiveLists copies active lists from master to active and disabled lists from master to disabled.
// Catalog URLs are assigned list IDs 1..len(catalogURLs); extra active URLs get subsequent IDs.
func RouteActiveLists(dataDir string, activeURLs []string, catalogURLs []string) ([]ActiveList, error) {
	masterDir := filepath.Join(dataDir, "master")
	activeDir := filepath.Join(dataDir, "active")
	disabledDir := filepath.Join(dataDir, "disabled")

	if err := os.MkdirAll(activeDir, 0755); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(disabledDir, 0755); err != nil {
		return nil, err
	}

	cleanDir(activeDir)
	cleanDir(disabledDir)

	activeMap := make(map[string]bool, len(activeURLs))
	for _, u := range activeURLs {
		activeMap[u] = true
	}

	seenURL := make(map[string]bool, len(catalogURLs)+len(activeURLs))
	var activeLists []ActiveList

	for idx, u := range catalogURLs {
		seenURL[u] = true
		listID := idx + 1
		hash := config.ListFileHash(u)
		masterPath := filepath.Join(masterDir, fmt.Sprintf("list_%s.txt", hash))
		if _, err := os.Stat(masterPath); os.IsNotExist(err) {
			continue
		}

		if activeMap[u] {
			activePath := filepath.Join(activeDir, fmt.Sprintf("list_%s.txt", hash))
			if err := copyFile(masterPath, activePath); err != nil {
				return nil, err
			}
			activeLists = append(activeLists, ActiveList{
				Path:   activePath,
				ListID: listID,
				URL:    u,
			})
		} else {
			disabledPath := filepath.Join(disabledDir, fmt.Sprintf("list_%s.txt", hash))
			if err := copyFile(masterPath, disabledPath); err != nil {
				return nil, err
			}
		}
	}

	extraID := len(catalogURLs) + 1
	for _, u := range activeURLs {
		if seenURL[u] {
			continue
		}
		seenURL[u] = true
		hash := config.ListFileHash(u)
		masterPath := filepath.Join(masterDir, fmt.Sprintf("list_%s.txt", hash))
		if _, err := os.Stat(masterPath); os.IsNotExist(err) {
			extraID++
			continue
		}
		activePath := filepath.Join(activeDir, fmt.Sprintf("list_%s.txt", hash))
		if err := copyFile(masterPath, activePath); err != nil {
			return nil, err
		}
		activeLists = append(activeLists, ActiveList{
			Path:   activePath,
			ListID: extraID,
			URL:    u,
		})
		extraID++
	}

	return activeLists, nil
}

func cleanDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	defer d.Close()
	names, err := d.Readdirnames(-1)
	if err != nil {
		return
	}
	for _, name := range names {
		_ = os.RemoveAll(filepath.Join(dir, name))
	}
}

func copyFile(src, dst string) error {
	if err := os.Link(src, dst); err == nil {
		return nil
	}
	source, err := os.Open(src)
	if err != nil {
		return err
	}
	defer source.Close()
	destination, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer destination.Close()
	_, err = io.Copy(destination, source)
	return err
}

func extractDomain(line string) string {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") || strings.HasPrefix(line, "[") || strings.HasPrefix(line, "@@") {
		return ""
	}
	if idx := strings.IndexByte(line, '#'); idx >= 0 {
		line = strings.TrimSpace(line[:idx])
		if line == "" {
			return ""
		}
	}

	// Hosts file format: "0.0.0.0 example.com" or "127.0.0.1\texample.com"
	fields := strings.Fields(line)
	if len(fields) >= 2 && (fields[0] == "0.0.0.0" || fields[0] == "127.0.0.1" || fields[0] == "::" || fields[0] == "::1") {
		d := strings.ToLower(strings.Trim(fields[1], "."))
		switch d {
		case "", "localhost", "localhost.localdomain", "local", "broadcasthost", "0.0.0.0", "127.0.0.1", "::1":
			return ""
		default:
			return d
		}
	}

	// Adblock format: "||example.com^" or "||example.com^$important"
	if strings.HasPrefix(line, "||") {
		d := strings.TrimPrefix(line, "||")
		if idx := strings.IndexByte(d, '^'); idx >= 0 {
			rest := d[idx+1:]
			if rest != "" && !strings.HasPrefix(rest, "$") {
				return ""
			}
			d = d[:idx]
		} else if idx := strings.IndexByte(d, '$'); idx >= 0 {
			d = d[:idx]
		}
		if strings.ContainsAny(d, "/ *") {
			return ""
		}
		d = strings.ToLower(strings.Trim(d, "."))
		if d == "" {
			return ""
		}
		return d
	}

	// Plain domain line
	if strings.ContainsAny(line, " \t/*$") {
		return ""
	}
	return strings.ToLower(strings.Trim(line, "."))
}

func NewEngine(dataDir string, lists []ActiveList, customRules []string) (*Engine, error) {
	var customEngine *urlfilter.DNSEngine

	if len(customRules) > 0 {
		text := strings.Join(customRules, "\n")
		fl := filterlist.NewString(&filterlist.StringConfig{
			ID:             rules.ListID(9999),
			RulesText:      text,
			IgnoreCosmetic: true,
		})
		storage, err := filterlist.NewRuleStorage([]filterlist.Interface{fl})
		if err != nil {
			log.Printf("Custom rule storage warning: %v", err)
		}
		if storage != nil {
			customEngine = urlfilter.NewDNSEngine(storage)
		}
	}

	cache, err := lru.New[string, cacheEntry](100000)
	if err != nil {
		return nil, fmt.Errorf("create lru cache: %w", err)
	}

	cacheKeyBytes, cacheKeyHex, keyErr := computeListsCacheKey(lists)
	bloomPath := ""
	if dataDir != "" {
		bloomPath = filepath.Join(dataDir, "bloom.bin")
	}

	conn := db.Conn()
	if bloomPath != "" && keyErr == nil && conn != nil {
		if bf, ok := tryLoadCachedBloom(conn, bloomPath, cacheKeyBytes, cacheKeyHex); ok {
			log.Printf("Loaded Bloom Filter cache from %s (%d active lists).", bloomPath, len(lists))
			return &Engine{
				customEngine: customEngine,
				bloomFilter:  bf,
				lruCache:     cache,
			}, nil
		}
	}

	engineBuildMu.Lock()
	defer engineBuildMu.Unlock()

	// Re-check after acquiring build lock in case a concurrent reload just finished.
	conn = db.Conn()
	if bloomPath != "" && keyErr == nil && conn != nil {
		if bf, ok := tryLoadCachedBloom(conn, bloomPath, cacheKeyBytes, cacheKeyHex); ok {
			return &Engine{
				customEngine: customEngine,
				bloomFilter:  bf,
				lruCache:     cache,
			}, nil
		}
	}

	bf := bloom.NewWithEstimates(5000000, 0.01)
	log.Printf("Parsing %d blocklists and building Bloom Filter / SQLite staging...", len(lists))

	if conn != nil {
		db.WriteMu.Lock()
		_, err := conn.Exec(`
			DROP TABLE IF EXISTS blocklist_domains_staging;
			CREATE TABLE blocklist_domains_staging (
				domain TEXT PRIMARY KEY,
				list_id INTEGER DEFAULT 0
			);
		`)
		db.WriteMu.Unlock()
		if err != nil {
			return nil, fmt.Errorf("create blocklist_domains_staging: %w", err)
		}
	}

	type domainEntry struct {
		domain string
		listID int
	}

	batch := make([]domainEntry, 0, stagingBatchSz)
	flushBatch := func() error {
		if conn == nil || len(batch) == 0 {
			batch = batch[:0]
			return nil
		}
		db.WriteMu.Lock()
		defer db.WriteMu.Unlock()

		tx, err := conn.Begin()
		if err != nil {
			return fmt.Errorf("begin staging tx: %w", err)
		}
		stmt, err := tx.Prepare("INSERT OR IGNORE INTO blocklist_domains_staging (domain, list_id) VALUES (?, ?)")
		if err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("prepare staging stmt: %w", err)
		}
		for _, item := range batch {
			if _, err := stmt.Exec(item.domain, item.listID); err != nil {
				_ = stmt.Close()
				_ = tx.Rollback()
				return fmt.Errorf("insert staging domain: %w", err)
			}
		}
		_ = stmt.Close()
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit staging tx: %w", err)
		}
		batch = batch[:0]
		return nil
	}

	domainCount := 0
	for _, list := range lists {
		file, err := os.Open(list.Path)
		if err != nil {
			log.Printf("Failed to open list %s: %v", list.Path, err)
			continue
		}
		scanner := bufio.NewScanner(file)
		scanner.Buffer(make([]byte, 64*1024), 1024*1024)
		for scanner.Scan() {
			d := extractDomain(scanner.Text())
			if d == "" {
				continue
			}
			bf.AddString(d)
			batch = append(batch, domainEntry{domain: d, listID: list.ListID})
			domainCount++

			if len(batch) >= stagingBatchSz {
				if err := flushBatch(); err != nil {
					_ = file.Close()
					return nil, err
				}
				log.Printf("Parsed %d domains so far...", domainCount)
			}
		}
		if err := scanner.Err(); err != nil {
			log.Printf("Error reading file %s: %v", list.Path, err)
		}
		_ = file.Close()
	}

	if err := flushBatch(); err != nil {
		return nil, err
	}

	if conn != nil {
		db.WriteMu.Lock()
		tx, err := conn.Begin()
		if err != nil {
			db.WriteMu.Unlock()
			return nil, fmt.Errorf("begin atomic swap tx: %w", err)
		}
		if _, err := tx.Exec(`
			DROP TABLE IF EXISTS blocklist_domains;
			ALTER TABLE blocklist_domains_staging RENAME TO blocklist_domains;
		`); err != nil {
			_ = tx.Rollback()
			db.WriteMu.Unlock()
			return nil, fmt.Errorf("swap blocklist_domains: %w", err)
		}
		if keyErr == nil {
			if _, err := tx.Exec(
				"INSERT INTO app_state (key, value) VALUES ('blocklist_cache_key', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
				cacheKeyHex,
			); err != nil {
				_ = tx.Rollback()
				db.WriteMu.Unlock()
				return nil, fmt.Errorf("update blocklist_cache_key: %w", err)
			}
		}
		if err := tx.Commit(); err != nil {
			db.WriteMu.Unlock()
			return nil, fmt.Errorf("commit atomic swap tx: %w", err)
		}
		db.WriteMu.Unlock()
	}

	if bloomPath != "" && keyErr == nil {
		if err := saveCachedBloom(bloomPath, cacheKeyBytes, bf); err != nil {
			log.Printf("Warning: failed to save bloom.bin cache: %v", err)
		}
	}

	log.Printf("Successfully indexed %d domains into Bloom Filter and SQLite.", domainCount)
	debug.FreeOSMemory()

	return &Engine{
		customEngine: customEngine,
		bloomFilter:  bf,
		lruCache:     cache,
	}, nil
}

func computeListsCacheKey(lists []ActiveList) ([]byte, string, error) {
	h := sha256.New()
	var lenBuf [8]byte
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(lists)))
	h.Write(lenBuf[:])

	for _, item := range lists {
		info, err := os.Stat(item.Path)
		if err != nil {
			return nil, "", err
		}
		h.Write([]byte(item.Path))
		h.Write([]byte{0})
		binary.BigEndian.PutUint64(lenBuf[:], uint64(item.ListID))
		h.Write(lenBuf[:])
		binary.BigEndian.PutUint64(lenBuf[:], uint64(info.Size()))
		h.Write(lenBuf[:])
		binary.BigEndian.PutUint64(lenBuf[:], uint64(info.ModTime().UnixNano()))
		h.Write(lenBuf[:])
	}
	sum := h.Sum(nil)
	return sum, hex.EncodeToString(sum), nil
}

func tryLoadCachedBloom(conn *sql.DB, bloomPath string, keyBytes []byte, keyHex string) (*bloom.BloomFilter, bool) {
	if conn == nil {
		return nil, false
	}
	var dbKey string
	if err := conn.QueryRow("SELECT value FROM app_state WHERE key = 'blocklist_cache_key'").Scan(&dbKey); err != nil || dbKey != keyHex {
		return nil, false
	}

	var tableName string
	if err := conn.QueryRow("SELECT name FROM sqlite_master WHERE type='table' AND name='blocklist_domains'").Scan(&tableName); err != nil || tableName != "blocklist_domains" {
		return nil, false
	}

	f, err := os.Open(bloomPath)
	if err != nil {
		return nil, false
	}
	defer f.Close()

	header := make([]byte, len(bloomCacheMagic)+sha256.Size)
	if _, err := io.ReadFull(f, header); err != nil {
		return nil, false
	}
	if string(header[:len(bloomCacheMagic)]) != bloomCacheMagic {
		return nil, false
	}
	if !bytes.Equal(header[len(bloomCacheMagic):], keyBytes) {
		return nil, false
	}

	bf := new(bloom.BloomFilter)
	if _, err := bf.ReadFrom(f); err != nil {
		return nil, false
	}
	return bf, true
}

func saveCachedBloom(bloomPath string, keyBytes []byte, bf *bloom.BloomFilter) error {
	dir := filepath.Dir(bloomPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "bloom.bin.tmp.*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write([]byte(bloomCacheMagic)); err != nil {
		return err
	}
	if _, err := tmp.Write(keyBytes); err != nil {
		return err
	}
	if _, err := bf.WriteTo(tmp); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, bloomPath); err != nil {
		return err
	}
	renamed = true
	return nil
}

// Check returns true if the domain is blocked, along with the rule text and list ID.
func (e *Engine) Check(domain string, qtype uint16) (bool, string, int) {
	domain = strings.TrimSuffix(strings.TrimSpace(domain), ".")
	domain = strings.ToLower(domain)
	if domain == "" {
		return false, "", 0
	}

	// 1. Check Custom Rules (InMemory) — whitelist overrides blocklists.
	if e.customEngine != nil {
		res, matched := e.customEngine.Match(domain)
		if matched && res != nil {
			if res.NetworkRule != nil {
				if res.NetworkRule.Whitelist {
					return false, res.NetworkRule.Text(), 9999
				}
				return true, res.NetworkRule.Text(), 9999
			}
			if len(res.HostRulesV4) > 0 {
				return true, res.HostRulesV4[0].Text(), 9999
			}
			if len(res.HostRulesV6) > 0 {
				return true, res.HostRulesV6[0].Text(), 9999
			}
		}
	}

	// 2. Check LRU Cache
	if entry, ok := e.lruCache.Get(domain); ok {
		return entry.blocked, entry.rule, entry.listID
	}

	// 3. Prepare domains to check (exact + parents)
	domainsToCheck := []string{domain}
	parts := strings.Split(domain, ".")
	for i := 1; i < len(parts)-1; i++ {
		domainsToCheck = append(domainsToCheck, strings.Join(parts[i:], "."))
	}

	// 4. Check Bloom Filter -> SQLite
	if conn := db.Conn(); conn != nil && e.bloomFilter != nil {
		for _, d := range domainsToCheck {
			if e.bloomFilter.TestString(d) {
				var listID sql.NullInt64
				err := conn.QueryRow("SELECT list_id FROM blocklist_domains WHERE domain = ?", d).Scan(&listID)
				if err == nil {
					lid := 0
					if listID.Valid {
						lid = int(listID.Int64)
					}
					entry := cacheEntry{
						blocked: true,
						rule:    "Blocklist: " + d,
						listID:  lid,
					}
					e.lruCache.Add(domain, entry)
					return true, entry.rule, entry.listID
				}
			}
		}
	}

	// 5. Update LRU and Return
	e.lruCache.Add(domain, cacheEntry{blocked: false})
	return false, "", 0
}
