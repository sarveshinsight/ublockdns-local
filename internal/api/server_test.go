package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ugzv/ublockdnsclient/internal/config"
	"github.com/ugzv/ublockdnsclient/internal/db"
	"github.com/ugzv/ublockdnsclient/internal/resolver"
)

func newTestAPIServer(t *testing.T) (*Server, *resolver.Server, string) {
	t.Helper()
	dir := t.TempDir()
	if err := db.InitDB(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	cfgPath := filepath.Join(dir, "config.yaml")
	cfg := &config.Config{
		UpstreamDNS: "1.1.1.1:853",
		ListenAddr:  "127.0.0.1:0",
		Blocklists:  []string{config.Catalog[0].URL},
		CustomRules: []string{"@@||youtube.com^"},
	}
	if err := config.SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	res := resolver.NewServer("127.0.0.1:0", cfg.UpstreamDNS, nil)
	res.SetDataDir(dir)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = res.Shutdown(ctx)
	})

	apiSrv := NewServer("127.0.0.1:8080", cfg, res, cfgPath, nil)
	apiSrv.SetDataDir(dir)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = apiSrv.Shutdown(ctx)
	})
	return apiSrv, res, dir
}

func TestSecurityHeadersHostAllowlistAndStrictCORS(t *testing.T) {
	apiSrv, _, _ := newTestAPIServer(t)
	h := apiSrv.Routes()

	// Disallowed Host header -> 403.
	reqBadHost := httptest.NewRequest(http.MethodGet, "http://evil.com:8080/api/health", nil)
	reqBadHost.Host = "evil.com:8080"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, reqBadHost)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for evil Host header, got %d", rec.Code)
	}

	// Custom allowed host via UBLOCKDNS_ALLOWED_HOSTS.
	t.Setenv("UBLOCKDNS_ALLOWED_HOSTS", "console.local")
	reqEnvHost := httptest.NewRequest(http.MethodGet, "http://console.local:8080/api/health", nil)
	reqEnvHost.Host = "console.local:8080"
	recEnv := httptest.NewRecorder()
	h.ServeHTTP(recEnv, reqEnvHost)
	if recEnv.Code != http.StatusOK {
		t.Fatalf("expected 200 for allowed env Host, got %d", recEnv.Code)
	}

	// Security headers check.
	if recEnv.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing nosniff header")
	}
	if recEnv.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing X-Frame-Options DENY")
	}
	if recEnv.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("missing Referrer-Policy")
	}
	if !strings.Contains(recEnv.Header().Get("Content-Security-Policy"), "default-src 'self'") {
		t.Fatalf("unexpected CSP: %q", recEnv.Header().Get("Content-Security-Policy"))
	}

	// Untrusted Origin must not get Access-Control-Allow-Origin and POST must be blocked.
	reqBadCORS := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/config", nil)
	reqBadCORS.Host = "127.0.0.1:8080"
	reqBadCORS.Header.Set("Origin", "https://evil.example")
	recBadCORS := httptest.NewRecorder()
	h.ServeHTTP(recBadCORS, reqBadCORS)
	if acao := recBadCORS.Header().Get("Access-Control-Allow-Origin"); acao != "" {
		t.Fatalf("expected empty Access-Control-Allow-Origin for evil origin, got %q", acao)
	}

	reqCSRFPost := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/updater/force", nil)
	reqCSRFPost.Host = "127.0.0.1:8080"
	reqCSRFPost.Header.Set("Origin", "https://evil.example")
	recCSRFPost := httptest.NewRecorder()
	h.ServeHTTP(recCSRFPost, reqCSRFPost)
	if recCSRFPost.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin POST, got %d", recCSRFPost.Code)
	}

	// Port 5173 dev Origin is rejected unless UBLOCKDNS_DEV_CORS=1.
	reqDevDenied := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/config", nil)
	reqDevDenied.Host = "127.0.0.1:8080"
	reqDevDenied.Header.Set("Origin", "http://localhost:5173")
	recDevDenied := httptest.NewRecorder()
	h.ServeHTTP(recDevDenied, reqDevDenied)
	if acao := recDevDenied.Header().Get("Access-Control-Allow-Origin"); acao != "" {
		t.Fatalf("expected empty Access-Control-Allow-Origin for 5173 without UBLOCKDNS_DEV_CORS=1, got %q", acao)
	}

	// Trusted dev Origin http://localhost:5173 is allowed when UBLOCKDNS_DEV_CORS=1.
	t.Setenv("UBLOCKDNS_DEV_CORS", "1")
	reqDevCORS := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/config", nil)
	reqDevCORS.Host = "127.0.0.1:8080"
	reqDevCORS.Header.Set("Origin", "http://localhost:5173")
	recDevCORS := httptest.NewRecorder()
	h.ServeHTTP(recDevCORS, reqDevCORS)
	if acao := recDevCORS.Header().Get("Access-Control-Allow-Origin"); acao != "http://localhost:5173" {
		t.Fatalf("expected Access-Control-Allow-Origin http://localhost:5173, got %q", acao)
	}
}

func TestPasscodeAuthLockStreamTokenAndRateLimit(t *testing.T) {
	apiSrv, _, dir := newTestAPIServer(t)
	h := apiSrv.Routes()
	t.Setenv("UBLOCKDNS_STREAM_TOKEN", "secret-stream-tok")

	// Initially unlocked.
	reqStatus := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/auth/status", nil)
	recStatus := httptest.NewRecorder()
	h.ServeHTTP(recStatus, reqStatus)
	if recStatus.Code != http.StatusOK || !strings.Contains(recStatus.Body.String(), `"enabled":false`) {
		t.Fatalf("unexpected initial auth status: %d %s", recStatus.Code, recStatus.Body.String())
	}

	// Reject short passcodes (<6 chars) while unlocked.
	reqShort := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/auth/passcode", bytes.NewBufferString(`{"current_passcode":"","new_passcode":"123"}`))
	reqShort.Header.Set("Content-Type", "application/json")
	recShort := httptest.NewRecorder()
	h.ServeHTTP(recShort, reqShort)
	if recShort.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for short passcode, got %d: %s", recShort.Code, recShort.Body.String())
	}

	// Set passcode while unlocked.
	setBody := bytes.NewBufferString(`{"current_passcode":"","new_passcode":"hunter2"}`)
	reqSet := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/auth/passcode", setBody)
	reqSet.Header.Set("Content-Type", "application/json")
	recSet := httptest.NewRecorder()
	h.ServeHTTP(recSet, reqSet)
	if recSet.Code != http.StatusOK {
		t.Fatalf("expected 200 setting passcode, got %d: %s", recSet.Code, recSet.Body.String())
	}
	info, err := os.Stat(filepath.Join(dir, "auth.json"))
	if err != nil {
		t.Fatalf("expected auth.json persisted: %v", err)
	}
	_ = info

	// Protected API without cookie must fail with 401.
	reqProtected := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/config", nil)
	recProtected := httptest.NewRecorder()
	h.ServeHTTP(recProtected, reqProtected)
	if recProtected.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when locked, got %d", recProtected.Code)
	}

	// /api/health remains accessible when locked.
	reqHealth := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/health", nil)
	recHealth := httptest.NewRecorder()
	h.ServeHTTP(recHealth, reqHealth)
	if recHealth.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/health while locked, got %d", recHealth.Code)
	}

	// Stream endpoint accepts UBLOCKDNS_STREAM_TOKEN while locked, but /api/config must NOT.
	reqStreamTok := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/stream/since?after_id=0", nil)
	reqStreamTok.Header.Set("Authorization", "Bearer secret-stream-tok")
	recStreamTok := httptest.NewRecorder()
	h.ServeHTTP(recStreamTok, reqStreamTok)
	if recStreamTok.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/stream/since with stream token, got %d", recStreamTok.Code)
	}

	reqConfigTok := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/config", nil)
	reqConfigTok.Header.Set("Authorization", "Bearer secret-stream-tok")
	recConfigTok := httptest.NewRecorder()
	h.ServeHTTP(recConfigTok, reqConfigTok)
	if recConfigTok.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on /api/config with read-only stream token, got %d", recConfigTok.Code)
	}

	// Login with valid passcode sets HttpOnly Strict cookie.
	reqLogin := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/auth/login", bytes.NewBufferString(`{"passcode":"hunter2"}`))
	reqLogin.RemoteAddr = "127.0.0.1:55555"
	recLogin := httptest.NewRecorder()
	h.ServeHTTP(recLogin, reqLogin)
	if recLogin.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid login, got %d", recLogin.Code)
	}
	cookies := recLogin.Result().Cookies()
	if len(cookies) == 0 || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("expected HttpOnly SameSite=Strict cookie, got %+v", cookies)
	}

	// Using cookie unlocks /api/config.
	reqCfgCookie := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/config", nil)
	reqCfgCookie.AddCookie(cookies[0])
	recCfgCookie := httptest.NewRecorder()
	h.ServeHTTP(recCfgCookie, reqCfgCookie)
	if recCfgCookie.Code != http.StatusOK {
		t.Fatalf("expected 200 with session cookie, got %d", recCfgCookie.Code)
	}

	// Wrong passcode triggers per-IP rate limit after 5 failures.
	for i := 0; i < loginMaxFailures; i++ {
		reqBad := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/auth/login", bytes.NewBufferString(`{"passcode":"wrong"}`))
		reqBad.RemoteAddr = "127.0.0.1:44444"
		recBad := httptest.NewRecorder()
		h.ServeHTTP(recBad, reqBad)
		if recBad.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i, recBad.Code)
		}
	}
	reqRateLimited := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/auth/login", bytes.NewBufferString(`{"passcode":"hunter2"}`))
	reqRateLimited.RemoteAddr = "127.0.0.1:44444"
	recRateLimited := httptest.NewRecorder()
	h.ServeHTTP(recRateLimited, reqRateLimited)
	if recRateLimited.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 rate limit, got %d", recRateLimited.Code)
	}

	// Disable passcode via empty new_passcode while authenticated.
	reqDisable := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/auth/passcode", bytes.NewBufferString(`{"current_passcode":"hunter2","new_passcode":""}`))
	reqDisable.AddCookie(cookies[0])
	recDisable := httptest.NewRecorder()
	h.ServeHTTP(recDisable, reqDisable)
	if recDisable.Code != http.StatusOK || !strings.Contains(recDisable.Body.String(), `"enabled":false`) {
		t.Fatalf("expected passcode disabled, got %d %s", recDisable.Code, recDisable.Body.String())
	}
}

func TestAnalyticsProxyRewriteAndOffline503(t *testing.T) {
	apiSrv, _, _ := newTestAPIServer(t)
	h := apiSrv.Routes()

	// Offline analytics server -> 503 JSON.
	t.Setenv("UBLOCKDNS_ANALYTICS_URL", "http://127.0.0.1:1")
	reqOff := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/analytics/insights?window=1h", nil)
	recOff := httptest.NewRecorder()
	h.ServeHTTP(recOff, reqOff)
	if recOff.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when analytics offline, got %d", recOff.Code)
	}
	var body map[string]interface{}
	if err := json.Unmarshal(recOff.Body.Bytes(), &body); err != nil || body["available"] != false {
		t.Fatalf("unexpected 503 body: %s", recOff.Body.String())
	}

	// Online analytics sidecar -> rewrites /api/analytics/<rest> -> /api/ml/<rest> and strips Cookie.
	var gotPath, gotQuery, gotCookie string
	mlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		gotCookie = r.Header.Get("Cookie")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"available":true,"score":0.1}`))
	}))
	defer mlSrv.Close()

	t.Setenv("UBLOCKDNS_ANALYTICS_URL", mlSrv.URL)
	reqOn := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/analytics/anomalies?limit=25", nil)
	reqOn.Header.Set("Cookie", "ublockdns_session=secret")
	recOn := httptest.NewRecorder()
	h.ServeHTTP(recOn, reqOn)
	if recOn.Code != http.StatusOK || gotPath != "/api/ml/anomalies" || gotQuery != "limit=25" || gotCookie != "" {
		t.Fatalf("proxy rewrite mismatch: code=%d path=%q query=%q cookie=%q", recOn.Code, gotPath, gotQuery, gotCookie)
	}

	// Path traversal attempts must be rejected cleanly with 400 and never forwarded.
	for _, badPath := range []string{
		"/api/analytics/../health",
		"/api/analytics/anomalies/../health",
		"/api/analytics/%2e%2e/health",
	} {
		gotPath = ""
		reqTrav := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080"+badPath, nil)
		recTrav := httptest.NewRecorder()
		h.ServeHTTP(recTrav, reqTrav)
		if recTrav.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for traversal path %q, got %d", badPath, recTrav.Code)
		}
		if gotPath != "" {
			t.Fatalf("traversal path %q was forwarded to %q", badPath, gotPath)
		}
	}

	// Streaming SSE proxy on /api/analytics/stream -> /api/ml/stream.
	sseSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/ml/stream" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: {\"ok\":true}\n\n"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	}))
	defer sseSrv.Close()
	t.Setenv("UBLOCKDNS_ANALYTICS_URL", sseSrv.URL)
	reqMLSSE := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/analytics/stream", nil)
	recMLSSE := httptest.NewRecorder()
	h.ServeHTTP(recMLSSE, reqMLSSE)
	if recMLSSE.Code != http.StatusOK || !strings.Contains(recMLSSE.Body.String(), "data: {\"ok\":true}") {
		t.Fatalf("analytics SSE proxy failed: code=%d body=%q", recMLSSE.Code, recMLSSE.Body.String())
	}
}

func TestConcurrentConfigUpdatesAndSSEEndpoint(t *testing.T) {
	apiSrv, _, _ := newTestAPIServer(t)
	ts := httptest.NewServer(apiSrv.Routes())
	defer ts.Close()

	// Concurrent reads and writes to /api/config under -race.
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if idx%2 == 0 {
				payload := `{"upstream_dns":"1.1.1.1:853,9.9.9.9:853","blocklists":["` + config.Catalog[0].URL + `"],"custom_rules":["@@||youtube.com^"]}`
				resp, err := http.Post(ts.URL+"/api/config", "application/json", strings.NewReader(payload))
				if err == nil {
					_ = resp.Body.Close()
				}
			} else {
				resp, err := http.Get(ts.URL + "/api/config")
				if err == nil {
					_ = resp.Body.Close()
				}
			}
			_ = apiSrv.GetConfigSnapshot()
		}(i)
	}
	wg.Wait()

	// Reject invalid config update (loopback upstream).
	respBad, err := http.Post(ts.URL+"/api/config", "application/json", strings.NewReader(`{"upstream_dns":"127.0.0.1:53"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = respBad.Body.Close()
	if respBad.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid upstream_dns, got %d", respBad.StatusCode)
	}

	// Verify /api/stream/queries emits SSE headers and initial connected comment cleanly.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	reqSSE, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/stream/queries", nil)
	respSSE, err := http.DefaultClient.Do(reqSSE)
	if err != nil {
		t.Fatal(err)
	}
	defer respSSE.Body.Close()
	if ct := respSSE.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("expected text/event-stream Content-Type, got %q", ct)
	}
	line, err := bufio.NewReader(respSSE.Body).ReadString('\n')
	if err != nil || !strings.Contains(line, ": connected") {
		t.Fatalf("expected initial SSE comment, got %q err=%v", line, err)
	}
}
