package filtering

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/ugzv/ublockdnsclient/internal/config"
	"github.com/ugzv/ublockdnsclient/internal/db"
)

func setupTestListFile(t *testing.T, dataDir, url, content string) {
	t.Helper()
	masterDir := filepath.Join(dataDir, "master")
	if err := os.MkdirAll(masterDir, 0755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(masterDir, fmt.Sprintf("list_%s.txt", config.ListFileHash(url)))
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
}

func TestWhitelistOverrideAndHostRules(t *testing.T) {
	dataDir := t.TempDir()
	if err := db.InitDB(dataDir); err != nil {
		t.Fatalf("InitDB failed: %v", err)
	}
	defer db.Close()

	list1URL := config.Catalog[0].URL
	list2URL := config.Catalog[1].URL
	setupTestListFile(t, dataDir, list1URL, "0.0.0.0 youtube.com\n||blocked-only.example^\n")
	setupTestListFile(t, dataDir, list2URL, "0.0.0.0 tracker.list2.example\n")

	catalogURLs := make([]string, len(config.Catalog))
	for i, c := range config.Catalog {
		catalogURLs[i] = c.URL
	}

	lists, err := RouteActiveLists(dataDir, []string{list1URL, list2URL}, catalogURLs)
	if err != nil {
		t.Fatalf("RouteActiveLists failed: %v", err)
	}

	customRules := []string{
		"@@||youtube.com^",
		"||custom-block.example^",
		"0.0.0.0 hostrule-v4.example",
		":: hostrule-v6.example",
	}

	eng, err := NewEngine(dataDir, lists, customRules)
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}

	// Whitelist @@ overrides blocklist entry on both root and subdomain.
	for _, dom := range []string{"youtube.com.", "www.youtube.com"} {
		blocked, rule, listID := eng.Check(dom, dns.TypeA)
		if blocked || listID != 9999 || !strings.Contains(rule, "youtube.com") {
			t.Fatalf("expected whitelist allow for %q, got blocked=%v rule=%q listID=%d", dom, blocked, rule, listID)
		}
	}

	// Custom network block rule returns listID 9999.
	if blocked, _, listID := eng.Check("custom-block.example", dns.TypeA); !blocked || listID != 9999 {
		t.Fatalf("expected custom-block.example blocked with listID 9999, got blocked=%v listID=%d", blocked, listID)
	}

	// Custom HostRulesV4 / HostRulesV6.
	if blocked, _, listID := eng.Check("hostrule-v4.example", dns.TypeA); !blocked || listID != 9999 {
		t.Fatalf("expected hostrule-v4.example blocked with listID 9999, got blocked=%v listID=%d", blocked, listID)
	}
	if blocked, _, listID := eng.Check("hostrule-v6.example", dns.TypeAAAA); !blocked || listID != 9999 {
		t.Fatalf("expected hostrule-v6.example blocked with listID 9999, got blocked=%v listID=%d", blocked, listID)
	}

	// Real list_id attribution for list 1 and list 2, including LRU cache hit!
	for attempt := 0; attempt < 2; attempt++ {
		if blocked, rule, listID := eng.Check("sub.blocked-only.example", dns.TypeA); !blocked || listID != 1 || rule != "Blocklist: blocked-only.example" {
			t.Fatalf("attempt %d: expected list 1 block, got blocked=%v rule=%q listID=%d", attempt, blocked, rule, listID)
		}
		if blocked, rule, listID := eng.Check("tracker.list2.example", dns.TypeA); !blocked || listID != 2 || rule != "Blocklist: tracker.list2.example" {
			t.Fatalf("attempt %d: expected list 2 block, got blocked=%v rule=%q listID=%d", attempt, blocked, rule, listID)
		}
	}
}

func TestAtomicSQLiteReloadAndBloomCache(t *testing.T) {
	dataDir := t.TempDir()
	if err := db.InitDB(dataDir); err != nil {
		t.Fatalf("InitDB failed: %v", err)
	}
	defer db.Close()

	list1URL := config.Catalog[0].URL
	setupTestListFile(t, dataDir, list1URL, "0.0.0.0 stable-domain.example\n")

	catalogURLs := []string{list1URL}
	lists, err := RouteActiveLists(dataDir, []string{list1URL}, catalogURLs)
	if err != nil {
		t.Fatal(err)
	}

	eng1, err := NewEngine(dataDir, lists, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Verify bloom.bin was created.
	bloomPath := filepath.Join(dataDir, "bloom.bin")
	info1, err := os.Stat(bloomPath)
	if err != nil || info1.Size() == 0 {
		t.Fatalf("expected bloom.bin cache to exist, err=%v", err)
	}

	// Reloading unchanged lists should hit bloom.bin cache and preserve list_id.
	engCached, err := NewEngine(dataDir, lists, nil)
	if err != nil {
		t.Fatal(err)
	}
	if blocked, _, listID := engCached.Check("stable-domain.example", dns.TypeA); !blocked || listID != 1 {
		t.Fatalf("expected cached engine block with listID 1, got blocked=%v listID=%d", blocked, listID)
	}

	// Prepare a large reload (>50k rows to exercise staging batching) while reading concurrently.
	var sb strings.Builder
	sb.WriteString("0.0.0.0 stable-domain.example\n")
	for i := 0; i < 52000; i++ {
		fmt.Fprintf(&sb, "0.0.0.0 reload-dom-%d.example\n", i)
	}
	// Ensure mtime/size changes.
	time.Sleep(10 * time.Millisecond)
	setupTestListFile(t, dataDir, list1URL, sb.String())
	lists2, err := RouteActiveLists(dataDir, []string{list1URL}, catalogURLs)
	if err != nil {
		t.Fatal(err)
	}

	var stopReaders atomic.Bool
	var sawMiss atomic.Bool
	var wg sync.WaitGroup
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stopReaders.Load() {
				// Direct SQLite lookup simulating uncached live DNS check during reload.
				var lid int
				err := db.DB.QueryRow("SELECT list_id FROM blocklist_domains WHERE domain = ?", "stable-domain.example").Scan(&lid)
				if err != nil || lid != 1 {
					sawMiss.Store(true)
					return
				}
			}
		}()
	}

	eng2, err := NewEngine(dataDir, lists2, nil)
	stopReaders.Store(true)
	wg.Wait()

	if err != nil {
		t.Fatalf("large NewEngine reload failed: %v", err)
	}
	if sawMiss.Load() {
		t.Fatalf("live DNS lookup observed missing/empty blocklist_domains during atomic reload")
	}
	if blocked, _, listID := eng2.Check("reload-dom-51999.example", dns.TypeA); !blocked || listID != 1 {
		t.Fatalf("expected reload-dom-51999.example blocked with listID 1, got blocked=%v listID=%d", blocked, listID)
	}
	_ = eng1
}
