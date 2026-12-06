package updater

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ugzv/ublockdnsclient/internal/config"
	"github.com/ugzv/ublockdnsclient/internal/db"
)

const maxBlocklistBytes int64 = 50 << 20 // 50 MiB

type Updater struct {
	dataDir        string
	mu             sync.RWMutex
	onSyncComplete func()
	extraURLsFunc  func() []string
	syncMu         sync.Mutex
	httpClient     *http.Client
	ForceSync      chan bool
}

func NewUpdater(dataDir string, onSyncComplete func()) *Updater {
	return &Updater{
		dataDir:        dataDir,
		onSyncComplete: onSyncComplete,
		httpClient:     newSafeHTTPClient(),
		ForceSync:      make(chan bool, 1),
	}
}

func (u *Updater) SetOnSyncComplete(fn func()) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.onSyncComplete = fn
}

func (u *Updater) SetExtraURLsFunc(fn func() []string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.extraURLsFunc = fn
}

func (u *Updater) getHTTPClient() *http.Client {
	u.mu.RLock()
	c := u.httpClient
	u.mu.RUnlock()
	if c != nil {
		return c
	}
	return newSafeHTTPClient()
}

func newSafeHTTPClient() *http.Client {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	transport := &http.Transport{
		Proxy:                 nil,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          10,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if config.IsBlockedHostname(host) {
				return nil, fmt.Errorf("blocked host: %s", host)
			}
			if ip := net.ParseIP(host); ip != nil {
				if config.IsBlockedIP(ip) {
					return nil, fmt.Errorf("blocked non-public IP: %s", ip.String())
				}
				return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			}

			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			var safeIP net.IP
			for _, ipAddr := range ips {
				if config.IsBlockedIP(ipAddr.IP) {
					return nil, fmt.Errorf("host %s resolved to blocked IP %s", host, ipAddr.IP.String())
				}
				if safeIP == nil {
					safeIP = ipAddr.IP
				}
			}
			if safeIP == nil {
				return nil, fmt.Errorf("no valid IP addresses resolved for %s", host)
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(safeIP.String(), port))
		},
	}

	return &http.Client{
		Timeout:   30 * time.Second,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("stopped after 5 redirects")
			}
			if req.URL.Scheme != "https" {
				return fmt.Errorf("redirect to non-HTTPS scheme %q blocked", req.URL.Scheme)
			}
			host := req.URL.Hostname()
			if config.IsBlockedHostname(host) {
				return fmt.Errorf("redirect to blocked host %q", host)
			}
			if ip := net.ParseIP(host); ip != nil && config.IsBlockedIP(ip) {
				return fmt.Errorf("redirect to blocked IP %q", ip.String())
			}
			return nil
		},
	}
}

func (u *Updater) Start(ctx context.Context) {
	if conn := db.Conn(); conn != nil {
		db.WriteMu.Lock()
		_, _ = conn.Exec("CREATE TABLE IF NOT EXISTS app_state (key TEXT PRIMARY KEY, value TEXT)")
		db.WriteMu.Unlock()

		var lastUpdateStr string
		err := conn.QueryRow("SELECT value FROM app_state WHERE key = 'last_update'").Scan(&lastUpdateStr)
		var lastUpdate time.Time
		if err == nil {
			ts, _ := strconv.ParseInt(lastUpdateStr, 10, 64)
			lastUpdate = time.Unix(ts, 0)
		}

		now := time.Now()
		y, m, d := now.Date()
		todayMidnight := time.Date(y, m, d, 0, 0, 0, 0, now.Location())

		// Catch-up logic: If we never updated today (after 12:00 AM), do it now.
		if lastUpdate.Before(todayMidnight) {
			u.SyncMasterContext(ctx)
		}
	}

	for {
		now := time.Now()
		nextMidnight := time.Date(now.Year(), now.Month(), now.Day()+1, 0, 0, 0, 0, now.Location())
		duration := nextMidnight.Sub(now)

		timer := time.NewTimer(duration)

		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			u.SyncMasterContext(ctx)
		case <-u.ForceSync:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			u.SyncMasterContext(ctx)
		}
	}
}

func (u *Updater) GetStatus() (lastUpdate int64, nextUpdate int64) {
	if conn := db.Conn(); conn != nil {
		var lastUpdateStr string
		_ = conn.QueryRow("SELECT value FROM app_state WHERE key = 'last_update'").Scan(&lastUpdateStr)
		lastUpdate, _ = strconv.ParseInt(lastUpdateStr, 10, 64)
	}

	now := time.Now()
	nextMidnight := time.Date(now.Year(), now.Month(), now.Day()+1, 0, 0, 0, 0, now.Location())
	return lastUpdate, nextMidnight.Unix()
}

func (u *Updater) SyncMaster() {
	u.SyncMasterContext(context.Background())
}

func (u *Updater) SyncMasterContext(ctx context.Context) {
	if !u.syncMu.TryLock() {
		log.Printf("Updater: sync already in progress, skipping")
		return
	}
	defer u.syncMu.Unlock()

	masterDir := filepath.Join(u.dataDir, "master")
	if err := os.MkdirAll(masterDir, 0755); err != nil {
		log.Printf("Updater: failed to create master dir: %v", err)
		return
	}

	urls := u.collectSyncURLs()
	expectedNames := make(map[string]bool, len(urls))
	for _, rawURL := range urls {
		expectedNames[fmt.Sprintf("list_%s.txt", config.ListFileHash(rawURL))] = true
	}
	cleanMasterDir(masterDir, expectedNames)

	log.Printf("Updater: syncing master list repository...")
	client := u.getHTTPClient()

	for i, rawURL := range urls {
		if ctx.Err() != nil {
			return
		}

		parsed, err := url.Parse(rawURL)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
			log.Printf("Updater: skipping non-HTTPS or invalid URL %q", rawURL)
			continue
		}

		hash := config.ListFileHash(rawURL)
		filename := filepath.Join(masterDir, fmt.Sprintf("list_%s.txt", hash))

		info, err := os.Stat(filename)
		if err == nil && info.Size() > 0 && time.Since(info.ModTime()) < 24*time.Hour {
			continue // Valid cache
		}

		log.Printf("Updater: downloading blocklist %d: %s", i+1, rawURL)
		if err := downloadBlocklistAtomic(ctx, client, rawURL, masterDir, filename); err != nil {
			log.Printf("Updater: failed to download %s: %v", rawURL, err)
			continue
		}
	}

	if conn := db.Conn(); conn != nil {
		nowUnix := fmt.Sprintf("%d", time.Now().Unix())
		db.WriteMu.Lock()
		_, _ = conn.Exec("INSERT INTO app_state (key, value) VALUES ('last_update', ?) ON CONFLICT(key) DO UPDATE SET value = ?", nowUnix, nowUnix)
		db.WriteMu.Unlock()
	}

	log.Printf("Updater: master list repository sync complete.")

	u.mu.RLock()
	cb := u.onSyncComplete
	u.mu.RUnlock()
	if cb != nil {
		cb()
	}
}

func (u *Updater) collectSyncURLs() []string {
	seen := make(map[string]bool, len(config.Catalog))
	urls := make([]string, 0, len(config.Catalog))
	for _, item := range config.Catalog {
		if item.URL != "" && !seen[item.URL] {
			seen[item.URL] = true
			urls = append(urls, item.URL)
		}
	}

	u.mu.RLock()
	extraFn := u.extraURLsFunc
	u.mu.RUnlock()
	if extraFn != nil {
		for _, raw := range extraFn() {
			if raw != "" && !seen[raw] {
				seen[raw] = true
				urls = append(urls, raw)
			}
		}
	}
	return urls
}

func cleanMasterDir(masterDir string, expectedNames map[string]bool) {
	entries, err := os.ReadDir(masterDir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if strings.HasSuffix(name, ".tmp") || strings.Contains(name, ".tmp.") || (strings.HasPrefix(name, "list_") && strings.HasSuffix(name, ".txt") && !expectedNames[name]) {
			_ = os.Remove(filepath.Join(masterDir, name))
		}
	}
}

func downloadBlocklistAtomic(ctx context.Context, client *http.Client, rawURL, masterDir, dstPath string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("status %d", resp.StatusCode)
	}

	tmp, err := os.CreateTemp(masterDir, filepath.Base(dstPath)+".tmp.*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	limited := io.LimitReader(resp.Body, maxBlocklistBytes+1)
	written, err := io.Copy(tmp, limited)
	if err != nil {
		return fmt.Errorf("read body: %w", err)
	}
	if written > maxBlocklistBytes {
		return fmt.Errorf("blocklist exceeds %d byte limit", maxBlocklistBytes)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return fmt.Errorf("rename temp file: %w", err)
	}
	renamed = true
	return nil
}
