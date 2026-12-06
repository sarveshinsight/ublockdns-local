package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"
	"github.com/ugzv/ublockdnsclient/internal/config"
	"github.com/ugzv/ublockdnsclient/internal/resolver"
	"github.com/ugzv/ublockdnsclient/internal/updater"
)

const defaultAnalyticsURL = "http://127.0.0.1:8090"

type Server struct {
	addr        string
	dataDir     string
	configMu    sync.RWMutex
	config      *config.Config
	dnsResolver *resolver.Server
	configPath  string
	updater     *updater.Updater
	auth        *authManager

	srvMu              sync.Mutex
	httpServer         *http.Server
	shuttingDown       atomic.Bool
	shutdownCtx        context.Context
	cancelCtx          context.CancelFunc
	reloadWg           sync.WaitGroup
	analyticsTransport *http.Transport
}

func NewServer(addr string, cfg *config.Config, dnsResolver *resolver.Server, configPath string, upd *updater.Updater) *Server {
	ctx, cancel := context.WithCancel(context.Background())
	dataDir := "./data"
	return &Server{
		addr:        addr,
		dataDir:     dataDir,
		config:      cfg,
		dnsResolver: dnsResolver,
		configPath:  configPath,
		updater:     upd,
		auth:        newAuthManager(dataDir),
		shutdownCtx: ctx,
		cancelCtx:   cancel,
		analyticsTransport: &http.Transport{
			Proxy: nil,
			DialContext: (&net.Dialer{
				Timeout:   3 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			TLSHandshakeTimeout: 5 * time.Second,
		},
	}
}

func (s *Server) SetDataDir(dir string) {
	if dir == "" {
		return
	}
	s.configMu.Lock()
	s.dataDir = dir
	s.configMu.Unlock()
	s.auth.SetDataDir(dir)
}

// GetConfigSnapshot returns a deep copy of the active config safely under RLock.
func (s *Server) GetConfigSnapshot() config.Config {
	s.configMu.RLock()
	defer s.configMu.RUnlock()
	if s.config == nil {
		return config.Config{}
	}
	out := *s.config
	out.Blocklists = append([]string(nil), s.config.Blocklists...)
	out.CustomRules = append([]string(nil), s.config.CustomRules...)
	return out
}

// Routes constructs the hardened HTTP router.
func (s *Server) Routes() http.Handler {
	r := chi.NewRouter()

	r.Use(middleware.RequestID)
	r.Use(middleware.Logger)
	r.Use(middleware.Recoverer)
	r.Use(securityHeadersMiddleware)
	r.Use(s.hostAllowlistMiddleware)
	r.Use(cors.Handler(cors.Options{
		AllowOriginFunc:  s.isAllowedOrigin,
		AllowedMethods:   []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AllowedHeaders:   []string{"Accept", "Authorization", "Content-Type", "X-CSRF-Token", "X-Stream-Token"},
		ExposedHeaders:   []string{"Link"},
		AllowCredentials: true,
		MaxAge:           300,
	}))
	r.Use(s.originGuardMiddleware)

	r.Route("/api", func(r chi.Router) {
		// Unauthenticated endpoints (health & auth lifecycle).
		r.Group(func(r chi.Router) {
			r.Use(middleware.Timeout(60 * time.Second))
			r.Get("/health", s.handleHealth)
			r.Get("/auth/status", s.handleAuthStatus)
			r.Post("/auth/login", s.handleAuthLogin)
			r.Post("/auth/logout", s.handleAuthLogout)
		})

		// Live SSE stream (MUST NOT use 60s request timeout).
		r.With(s.requireStreamAuthMiddleware).Get("/stream/queries", s.handleStreamQueries)

		// Catch-up query stream endpoint (supports session cookie OR stream token).
		r.With(middleware.Timeout(60*time.Second), s.requireStreamAuthMiddleware).Get("/stream/since", s.handleStreamSince)

		// Analytics SSE proxy (MUST NOT use 60s request timeout).
		r.With(s.requireAuthMiddleware).Get("/analytics/stream", s.handleAnalyticsProxy)

		// Standard authenticated API routes with 60s timeout.
		r.Group(func(r chi.Router) {
			r.Use(middleware.Timeout(60 * time.Second))
			r.Use(s.requireAuthMiddleware)

			r.Post("/auth/passcode", s.handleAuthPasscode)
			r.Get("/config", s.handleGetConfig)
			r.Post("/config", s.handleUpdateConfig)
			r.Get("/logs", s.handleGetLogs)
			r.Get("/stats", s.handleGetStats)
			r.Get("/domain/{domain}", s.handleGetDomain)
			r.Get("/catalog", s.handleGetCatalog)
			r.Get("/updater/status", s.handleGetUpdaterStatus)
			r.Post("/updater/force", s.handleForceUpdate)

			r.HandleFunc("/analytics", s.handleAnalyticsProxy)
			r.HandleFunc("/analytics/*", s.handleAnalyticsProxy)
		})
	})

	// Serve the static frontend.
	fs := http.FileServer(http.Dir("./web/dist"))
	r.Handle("/*", fs)

	return r
}

func (s *Server) Start() error {
	srv := &http.Server{
		Addr:              s.addr,
		Handler:           s.Routes(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	s.srvMu.Lock()
	s.httpServer = srv
	s.srvMu.Unlock()

	log.Printf("Starting API server on %s", s.addr)
	err := srv.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) && s.shuttingDown.Load() {
		return nil
	}
	return err
}

func (s *Server) Shutdown(ctx context.Context) error {
	s.shuttingDown.Store(true)
	s.cancelCtx()

	var err error
	s.srvMu.Lock()
	srv := s.httpServer
	s.srvMu.Unlock()
	if srv != nil {
		err = srv.Shutdown(ctx)
	}

	reloadDone := make(chan struct{})
	go func() {
		s.reloadWg.Wait()
		close(reloadDone)
	}()
	select {
	case <-reloadDone:
	case <-ctx.Done():
		if err == nil {
			err = ctx.Err()
		}
	}
	if s.analyticsTransport != nil {
		s.analyticsTransport.CloseIdleConnections()
	}
	return err
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":       "ok",
		"auth_enabled": s.auth.IsEnabled(),
	})
}

func (s *Server) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	snap := s.GetConfigSnapshot()
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleUpdateConfig(w http.ResponseWriter, r *http.Request) {
	var newCfg config.Config
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&newCfg); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	s.configMu.Lock()
	candidate := *s.config
	candidate.Blocklists = append([]string(nil), newCfg.Blocklists...)
	candidate.CustomRules = append([]string(nil), newCfg.CustomRules...)
	candidate.UpstreamDNS = strings.TrimSpace(newCfg.UpstreamDNS)

	if err := config.ValidateConfig(&candidate, config.Catalog); err != nil {
		s.configMu.Unlock()
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := config.SaveConfig(s.configPath, &candidate); err != nil {
		s.configMu.Unlock()
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Reload normalized rules back cleanly so in-memory config matches disk.
	*s.config = candidate
	dataDir := s.dataDir
	cfgCopy := config.Config{
		UpstreamDNS: s.config.UpstreamDNS,
		ListenAddr:  s.config.ListenAddr,
		Blocklists:  append([]string(nil), s.config.Blocklists...),
		CustomRules: append([]string(nil), s.config.CustomRules...),
	}
	s.configMu.Unlock()

	if s.dnsResolver != nil {
		s.dnsResolver.SetUpstream(cfgCopy.UpstreamDNS)
	}

	if s.updater != nil && hasMissingMasterList(dataDir, cfgCopy.Blocklists) {
		select {
		case s.updater.ForceSync <- true:
		default:
		}
	}

	if s.dnsResolver != nil {
		s.reloadWg.Add(1)
		go func() {
			defer s.reloadWg.Done()
			if err := s.dnsResolver.ReloadConfig(&cfgCopy); err != nil {
				log.Printf("Error reloading config asynchronously: %v", err)
			}
		}()
	}

	writeJSON(w, http.StatusOK, cfgCopy)
}

func hasMissingMasterList(dataDir string, activeURLs []string) bool {
	masterDir := filepath.Join(dataDir, "master")
	for _, u := range activeURLs {
		p := filepath.Join(masterDir, fmt.Sprintf("list_%s.txt", config.ListFileHash(u)))
		if _, err := os.Stat(p); os.IsNotExist(err) {
			return true
		}
	}
	return false
}

func (s *Server) handleGetLogs(w http.ResponseWriter, r *http.Request) {
	limit := 500
	if l, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && l > 0 {
		limit = l
	}
	if limit > 5000 {
		limit = 5000
	}
	action := r.URL.Query().Get("action")
	rcode := r.URL.Query().Get("rcode")
	search := r.URL.Query().Get("search")

	logs := s.dnsResolver.GetRecentQueriesFiltered(limit, action, rcode, search)
	writeJSON(w, http.StatusOK, logs)
}

func (s *Server) handleGetStats(w http.ResponseWriter, r *http.Request) {
	hours := 24
	if h := r.URL.Query().Get("hours"); h != "" {
		if val, err := strconv.Atoi(h); err == nil {
			hours = val
		}
	} else if h := r.URL.Query().Get("range"); h != "" {
		if val, err := strconv.Atoi(strings.TrimSuffix(h, "h")); err == nil {
			hours = val
		}
	}
	stats := s.dnsResolver.GetStats(hours)
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleGetDomain(w http.ResponseWriter, r *http.Request) {
	domain := chi.URLParam(r, "domain")
	if domain == "" {
		writeJSONError(w, http.StatusBadRequest, "missing domain")
		return
	}
	stats := s.dnsResolver.GetDomainStats(domain)
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleGetCatalog(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, config.Catalog)
}

func (s *Server) handleGetUpdaterStatus(w http.ResponseWriter, r *http.Request) {
	last, next := s.updater.GetStatus()
	writeJSON(w, http.StatusOK, map[string]int64{
		"lastUpdate": last,
		"nextUpdate": next,
	})
}

func (s *Server) handleForceUpdate(w http.ResponseWriter, r *http.Request) {
	if s.updater != nil {
		select {
		case s.updater.ForceSync <- true:
		default:
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "Update triggered"})
}

func (s *Server) handleStreamSince(w http.ResponseWriter, r *http.Request) {
	var afterID int64
	if raw := r.URL.Query().Get("after_id"); raw != "" {
		if v, err := strconv.ParseInt(raw, 10, 64); err == nil && v >= 0 {
			afterID = v
		}
	}
	limit := 200
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			limit = v
		}
	}

	entries := s.dnsResolver.GetLogsSince(afterID, limit)
	writeJSON(w, http.StatusOK, entries)
}

func (s *Server) handleStreamQueries(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSONError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	_, _ = io.WriteString(w, ": connected\n\n")
	flusher.Flush()

	var afterID int64
	hasCursor := false
	if raw := r.URL.Query().Get("after_id"); raw != "" {
		if v, err := strconv.ParseInt(raw, 10, 64); err == nil && v >= 0 {
			afterID = v
			hasCursor = true
		}
	} else if raw := r.Header.Get("Last-Event-ID"); raw != "" {
		if v, err := strconv.ParseInt(raw, 10, 64); err == nil && v >= 0 {
			afterID = v
			hasCursor = true
		}
	}

	ch := s.dnsResolver.Subscribe()
	defer s.dnsResolver.Unsubscribe(ch)

	var lastSentID int64
	if hasCursor {
		catchUp := s.dnsResolver.GetLogsSince(afterID, 500)
		for _, entry := range catchUp {
			if err := writeSSEEvent(w, entry); err != nil {
				return
			}
			if entry.ID > lastSentID {
				lastSentID = entry.ID
			}
		}
		flusher.Flush()
	}

	keepalive := time.NewTicker(15 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.shutdownCtx.Done():
			return
		case <-keepalive.C:
			if _, err := io.WriteString(w, ": ping\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case entry, open := <-ch:
			if !open {
				return
			}
			if hasCursor && entry.ID <= lastSentID {
				continue
			}
			if err := writeSSEEvent(w, entry); err != nil {
				return
			}
			lastSentID = entry.ID
			flusher.Flush()
		}
	}
}

func writeSSEEvent(w io.Writer, entry resolver.LogEntry) error {
	payload, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "id: %d\ndata: %s\n\n", entry.ID, payload)
	return err
}

func (s *Server) handleAnalyticsProxy(w http.ResponseWriter, r *http.Request) {
	baseRaw := strings.TrimSpace(os.Getenv("UBLOCKDNS_ANALYTICS_URL"))
	if baseRaw == "" {
		baseRaw = defaultAnalyticsURL
	}
	target, err := url.Parse(baseRaw)
	if err != nil || target.Scheme == "" || target.Host == "" {
		writeAnalyticsOffline(w)
		return
	}

	if hasAnalyticsPathTraversal(r) {
		writeJSONError(w, http.StatusBadRequest, "invalid analytics path")
		return
	}

	rest := strings.TrimPrefix(r.URL.Path, "/api/analytics")
	if rest != "" && !strings.HasPrefix(rest, "/") {
		rest = "/" + rest
	}
	var rewrittenPath string
	if rest == "" {
		rewrittenPath = "/api/ml"
	} else {
		cleaned := path.Clean("/" + rest)
		if cleaned == "/" {
			rewrittenPath = "/api/ml"
		} else {
			rewrittenPath = "/api/ml" + cleaned
		}
	}

	proxy := &httputil.ReverseProxy{
		FlushInterval: -1,
		Transport:     s.analyticsTransport,
		Director: func(req *http.Request) {
			req.URL.Scheme = target.Scheme
			req.URL.Host = target.Host
			basePath := strings.TrimSuffix(target.Path, "/")
			req.URL.Path = basePath + rewrittenPath
			req.URL.RawPath = ""
			req.Host = target.Host
			req.Header.Del("Cookie")
		},
		ErrorHandler: func(rw http.ResponseWriter, req *http.Request, proxyErr error) {
			writeAnalyticsOffline(rw)
		},
	}

	proxy.ServeHTTP(w, r)
}

func hasAnalyticsPathTraversal(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return true
	}
	for _, raw := range []string{r.URL.Path, r.URL.EscapedPath(), r.RequestURI} {
		if raw == "" {
			continue
		}
		pathPart := strings.SplitN(raw, "?", 2)[0]
		if strings.Contains(pathPart, "\\") {
			return true
		}
		for _, seg := range strings.Split(pathPart, "/") {
			lower := strings.ToLower(seg)
			if seg == ".." || lower == "%2e%2e" || lower == "%2e." || lower == ".%2e" {
				return true
			}
		}
	}
	return false
}

func writeAnalyticsOffline(w http.ResponseWriter) {
	writeJSON(w, http.StatusServiceUnavailable, map[string]interface{}{
		"available": false,
		"error":     "analytics engine offline",
	})
}

func writeJSON(w http.ResponseWriter, status int, payload interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
