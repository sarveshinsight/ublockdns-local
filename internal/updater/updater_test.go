package updater

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ugzv/ublockdnsclient/internal/config"
)

func TestSafeHTTPClientBlocksSSRFAndHTTP(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("0.0.0.0 bad.example.com\n"))
	}))
	defer srv.Close()

	client := newSafeHTTPClient()
	// Direct loopback TLS server must be blocked by DialContext SSRF check.
	if _, err := client.Get(srv.URL); err == nil {
		t.Fatalf("expected SSRF block for loopback TLS URL %s", srv.URL)
	}

	// Non-HTTPS URL rejected before dialing in downloadBlocklistAtomic/SyncMaster.
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer httpSrv.Close()
	if _, err := client.Get(httpSrv.URL); err == nil {
		t.Fatalf("expected SSRF block for loopback HTTP URL %s", httpSrv.URL)
	}

	// CheckRedirect rejects downgrade to http:// and private IPs.
	req, _ := http.NewRequest(http.MethodGet, "http://example.com/list.txt", nil)
	if err := client.CheckRedirect(req, []*http.Request{req}); err == nil {
		t.Fatalf("expected redirect to http:// to be rejected")
	}

	privReq, _ := http.NewRequest(http.MethodGet, "https://169.254.169.254/latest/meta-data", nil)
	if err := client.CheckRedirect(privReq, []*http.Request{privReq}); err == nil {
		t.Fatalf("expected redirect to metadata IP to be rejected")
	}
}

func TestDownloadBlocklistAtomicAndSizeLimit(t *testing.T) {
	dir := t.TempDir()

	// Oversized payload test via mock RoundTripper (no external network).
	oversizedClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       &repeatReader{remaining: maxBlocklistBytes + 10},
				Header:     make(http.Header),
			}, nil
		}),
	}
	dstOversized := filepath.Join(dir, "oversized.txt")
	if err := downloadBlocklistAtomic(context.Background(), oversizedClient, "https://example.com/big.txt", dir, dstOversized); err == nil {
		t.Fatalf("expected error for >50MiB payload")
	}
	if _, err := os.Stat(dstOversized); !os.IsNotExist(err) {
		t.Fatalf("expected oversized destination file not to exist")
	}

	// Normal atomic write test.
	goodClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       ioNopCloser{strings.NewReader("0.0.0.0 tracker.example.com\n")},
				Header:     make(http.Header),
			}, nil
		}),
	}
	dstGood := filepath.Join(dir, fmt.Sprintf("list_%s.txt", config.ListFileHash("https://example.com/good.txt")))
	if err := downloadBlocklistAtomic(context.Background(), goodClient, "https://example.com/good.txt", dir, dstGood); err != nil {
		t.Fatalf("expected successful atomic download, got: %v", err)
	}
	data, err := os.ReadFile(dstGood)
	if err != nil {
		t.Fatalf("read downloaded file: %v", err)
	}
	if string(data) != "0.0.0.0 tracker.example.com\n" {
		t.Fatalf("unexpected file content: %q", string(data))
	}

	// Ensure no temp files remain.
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("expected only 1 file after atomic rename, got %d", len(entries))
	}
}

func TestSyncMasterTryLockAndCleanup(t *testing.T) {
	dir := t.TempDir()
	masterDir := filepath.Join(dir, "master")
	if err := os.MkdirAll(masterDir, 0755); err != nil {
		t.Fatal(err)
	}
	// Legacy MD5 file and leftover temp file should be cleaned.
	legacyMD5File := filepath.Join(masterDir, "list_0123456789abcdef0123456789abcdef.txt")
	tmpLeftover := filepath.Join(masterDir, "list_abc.tmp.123")
	_ = os.WriteFile(legacyMD5File, []byte("old"), 0644)
	_ = os.WriteFile(tmpLeftover, []byte("tmp"), 0644)

	var inFlight atomic.Int32
	var maxConcurrent atomic.Int32
	var totalSyncs atomic.Int32

	u := NewUpdater(dir, func() {
		totalSyncs.Add(1)
	})
	u.httpClient = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			cur := inFlight.Add(1)
			defer inFlight.Add(-1)
			for {
				prev := maxConcurrent.Load()
				if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(15 * time.Millisecond)
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       ioNopCloser{strings.NewReader("0.0.0.0 ads.test\n")},
				Header:     make(http.Header),
			}, nil
		}),
	}

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			u.SyncMaster()
		}()
	}
	wg.Wait()

	if maxConcurrent.Load() > 1 {
		t.Fatalf("expected TryLock to prevent concurrent downloads, got maxConcurrent=%d", maxConcurrent.Load())
	}
	if totalSyncs.Load() == 0 {
		t.Fatalf("expected at least one sync to complete")
	}
	if _, err := os.Stat(legacyMD5File); !os.IsNotExist(err) {
		t.Fatalf("expected legacy MD5 file to be cleaned")
	}
	if _, err := os.Stat(tmpLeftover); !os.IsNotExist(err) {
		t.Fatalf("expected leftover tmp file to be cleaned")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type ioNopCloser struct {
	*strings.Reader
}

func (ioNopCloser) Close() error { return nil }

type repeatReader struct {
	remaining int64
}

func (r *repeatReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, fmt.Errorf("EOF")
	}
	n := int64(len(p))
	if n > r.remaining {
		n = r.remaining
	}
	for i := int64(0); i < n; i++ {
		p[i] = 'a'
	}
	r.remaining -= n
	return int(n), nil
}

func (r *repeatReader) Close() error { return nil }
