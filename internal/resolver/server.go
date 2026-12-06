package resolver

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"math"
	"net"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"github.com/ugzv/ublockdnsclient/internal/config"
	"github.com/ugzv/ublockdnsclient/internal/core"
	"github.com/ugzv/ublockdnsclient/internal/db"
	"github.com/ugzv/ublockdnsclient/internal/filtering"
)

const (
	logQueueCapacity = 10000
	flushBatchSize   = 50
	flushInterval    = 2 * time.Second
	pruneEveryNFlush = 50
	maxQueryLogRows  = 100000
)

type Server struct {
	addr            string
	dataDir         string
	upstream        string
	upstreamTimeout time.Duration
	engine          *filtering.Engine
	client          *dns.Client
	mu              sync.RWMutex
	reloadMu        sync.Mutex

	srvMu        sync.Mutex
	udpServer    *dns.Server
	tcpServer    *dns.Server
	boundAddr    string
	shuttingDown atomic.Bool

	nextLogID atomic.Int64
	hub       *StreamHub

	recentMu  sync.RWMutex
	recentBuf []LogEntry

	logQueue    chan LogEntry
	flushCh     chan chan struct{}
	stopFlusher chan struct{}
	flusherDone chan struct{}
	stopOnce    sync.Once
}

type LogEntry struct {
	ID          int64   `json:"id"`
	TimestampMs int64   `json:"timestamp_ms"`
	ClientIP    string  `json:"client_ip"`
	Domain      string  `json:"domain"`
	Type        string  `json:"type"`
	Rcode       string  `json:"rcode"`
	Action      string  `json:"action"`
	Speed       string  `json:"speed"`
	LatencyMs   float64 `json:"latency_ms"`
	Seen        string  `json:"seen"`
	Rule        string  `json:"rule"`
	ListID      int     `json:"list_id"`
	Cached      bool    `json:"cached"`
	AnswerCount int     `json:"answer_count"`
}

type DomainCount struct {
	Domain string `json:"domain"`
	Count  int    `json:"count"`
}

func NewServer(addr string, upstream string, engine *filtering.Engine) *Server {
	s := &Server{
		addr:            addr,
		dataDir:         "./data",
		upstream:        upstream,
		upstreamTimeout: 5 * time.Second,
		engine:          engine,
		client: &dns.Client{
			Net:     "udp4",
			Timeout: 5 * time.Second,
		},
		hub:         NewStreamHub(),
		logQueue:    make(chan LogEntry, logQueueCapacity),
		flushCh:     make(chan chan struct{}),
		stopFlusher: make(chan struct{}),
		flusherDone: make(chan struct{}),
	}

	if conn := db.Conn(); conn != nil {
		var maxID sql.NullInt64
		if err := conn.QueryRow("SELECT COALESCE(MAX(id), 0) FROM query_logs").Scan(&maxID); err == nil && maxID.Valid {
			s.nextLogID.Store(maxID.Int64)
		}
	}

	go s.runFlusher()
	return s
}

func (s *Server) SetDataDir(dir string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if dir != "" {
		s.dataDir = dir
	}
}

func (s *Server) BoundAddr() string {
	s.srvMu.Lock()
	defer s.srvMu.Unlock()
	if s.boundAddr != "" {
		return s.boundAddr
	}
	return s.addr
}

func (s *Server) ListenAndServe() error {
	mux := dns.NewServeMux()
	mux.HandleFunc(".", s.handleRequest)

	pc, err := net.ListenPacket("udp4", s.addr)
	if err != nil {
		return fmt.Errorf("listen udp4 %s: %w", s.addr, err)
	}
	actualAddr := pc.LocalAddr().String()

	ln, err := net.Listen("tcp4", actualAddr)
	if err != nil {
		_ = pc.Close()
		return fmt.Errorf("listen tcp4 %s: %w", actualAddr, err)
	}

	udpSrv := &dns.Server{
		PacketConn: pc,
		Handler:    mux,
	}
	tcpSrv := &dns.Server{
		Listener: ln,
		Handler:  mux,
	}

	s.srvMu.Lock()
	s.udpServer = udpSrv
	s.tcpServer = tcpSrv
	s.boundAddr = actualAddr
	s.srvMu.Unlock()

	log.Printf("Starting DNS server on %s (udp4+tcp4), forwarding to %s", actualAddr, s.upstream)

	errCh := make(chan error, 2)
	go func() { errCh <- udpSrv.ActivateAndServe() }()
	go func() { errCh <- tcpSrv.ActivateAndServe() }()

	var firstErr error
	for i := 0; i < 2; i++ {
		if err := <-errCh; err != nil && !s.shuttingDown.Load() && !errors.Is(err, net.ErrClosed) {
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func (s *Server) Shutdown(ctx context.Context) error {
	s.shuttingDown.Store(true)

	s.srvMu.Lock()
	udpSrv := s.udpServer
	tcpSrv := s.tcpServer
	s.srvMu.Unlock()

	var errs []error
	if udpSrv != nil {
		if err := udpSrv.ShutdownContext(ctx); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	if tcpSrv != nil {
		if err := tcpSrv.ShutdownContext(ctx); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}

	s.stopOnce.Do(func() {
		close(s.stopFlusher)
	})
	select {
	case <-s.flusherDone:
	case <-ctx.Done():
		errs = append(errs, ctx.Err())
	}

	s.hub.CloseAll()
	return errors.Join(errs...)
}

func (s *Server) ReloadConfig(cfg *config.Config) error {
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()

	log.Printf("ReloadConfig starting with %d blocklists and %d custom rules", len(cfg.Blocklists), len(cfg.CustomRules))
	s.mu.RLock()
	dataDir := s.dataDir
	s.mu.RUnlock()

	catalogURLs := make([]string, len(config.Catalog))
	for i, l := range config.Catalog {
		catalogURLs[i] = l.URL
	}

	lists, err := filtering.RouteActiveLists(dataDir, cfg.Blocklists, catalogURLs)
	if err != nil {
		log.Printf("ReloadConfig RouteActiveLists error: %v", err)
		return err
	}

	newEngine, err := filtering.NewEngine(dataDir, lists, cfg.CustomRules)
	if err != nil {
		log.Printf("ReloadConfig NewEngine error: %v", err)
		return err
	}

	s.mu.Lock()
	s.upstream = cfg.UpstreamDNS
	s.engine = newEngine
	s.mu.Unlock()

	flushOSDNSCacheBestEffort()

	log.Printf("ReloadConfig SUCCESS")
	return nil
}

func flushOSDNSCacheBestEffort() {
	if runtime.GOOS == "windows" {
		go func() {
			if err := core.FlushDNSCaches(); err != nil {
				log.Printf("DNS cache flush warning: %v", err)
			}
		}()
		return
	}
	if runtime.GOOS == "linux" {
		// Skip OS DNS cache flush inside Linux containers or hosts without resolvectl.
		if _, err := os.Stat("/.dockerenv"); err == nil {
			return
		}
		if _, err := exec.LookPath("resolvectl"); err != nil {
			return
		}
	}
	go func() {
		_ = core.FlushDNSCaches()
	}()
}

func (s *Server) SetUpstream(up string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.upstream = up
}

func (s *Server) SetUpstreamTimeout(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d > 0 {
		s.upstreamTimeout = d
	}
}

func (s *Server) GetRecentQueries() []LogEntry {
	return s.GetRecentQueriesFiltered(5000, "", "", "")
}

func (s *Server) GetRecentQueriesFiltered(limit int, action, rcode, search string) []LogEntry {
	if limit <= 0 {
		limit = 500
	}
	if limit > 5000 {
		limit = 5000
	}

	logs := make([]LogEntry, 0)
	var maxDBID int64

	if conn := db.Conn(); conn != nil {
		var conds []string
		var args []interface{}

		if act := strings.TrimSpace(action); act != "" && !strings.EqualFold(act, "ALL") {
			conds = append(conds, "UPPER(action) = UPPER(?)")
			args = append(args, act)
		}
		if rc := strings.TrimSpace(rcode); rc != "" && !strings.EqualFold(rc, "ALL") {
			conds = append(conds, "UPPER(rcode) = UPPER(?)")
			args = append(args, rc)
		}
		if q := strings.TrimSpace(search); q != "" {
			pattern := "%" + escapeLike(strings.ToLower(q)) + "%"
			conds = append(conds, "(LOWER(domain) LIKE ? ESCAPE '\\' OR LOWER(client_ip) LIKE ? ESCAPE '\\' OR LOWER(COALESCE(rule, '')) LIKE ? ESCAPE '\\')")
			args = append(args, pattern, pattern, pattern)
		}

		query := `SELECT id, timestamp_ms, client_ip, domain, type, rcode, action, speed, latency_ms, rule, list_id, cached, answer_count, time FROM query_logs`
		if len(conds) > 0 {
			query += " WHERE " + strings.Join(conds, " AND ")
		}
		query += " ORDER BY id DESC LIMIT ?"
		args = append(args, limit)

		rows, err := conn.Query(query, args...)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				entry, scanErr := scanLogEntryRow(rows)
				if scanErr != nil {
					continue
				}
				if entry.ID > maxDBID {
					maxDBID = entry.ID
				}
				logs = append(logs, entry)
			}
		}
	}

	// Prepend any still-buffered entries not yet flushed to SQLite.
	pending := s.recentMemSince(maxDBID)
	if len(pending) > 0 {
		var matchedPending []LogEntry
		for i := len(pending) - 1; i >= 0; i-- {
			e := pending[i]
			if matchesLogFilter(e, action, rcode, search) {
				matchedPending = append(matchedPending, e)
			}
		}
		if len(matchedPending) > 0 {
			combined := make([]LogEntry, 0, len(matchedPending)+len(logs))
			combined = append(combined, matchedPending...)
			combined = append(combined, logs...)
			if len(combined) > limit {
				combined = combined[:limit]
			}
			logs = combined
		}
	}

	return logs
}

func matchesLogFilter(e LogEntry, action, rcode, search string) bool {
	if act := strings.TrimSpace(action); act != "" && !strings.EqualFold(act, "ALL") {
		if !strings.EqualFold(e.Action, act) {
			return false
		}
	}
	if rc := strings.TrimSpace(rcode); rc != "" && !strings.EqualFold(rc, "ALL") {
		if !strings.EqualFold(e.Rcode, rc) {
			return false
		}
	}
	if q := strings.ToLower(strings.TrimSpace(search)); q != "" {
		if !strings.Contains(strings.ToLower(e.Domain), q) &&
			!strings.Contains(strings.ToLower(e.ClientIP), q) &&
			!strings.Contains(strings.ToLower(e.Rule), q) {
			return false
		}
	}
	return true
}

func escapeLike(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `%`, `\%`)
	s = strings.ReplaceAll(s, `_`, `\_`)
	return s
}

func (s *Server) GetStats(hours int) map[string]interface{} {
	topQ := make([]DomainCount, 0)
	topB := make([]DomainCount, 0)
	histArr := make([]map[string]interface{}, 0)
	typeStats := make([]map[string]interface{}, 0)
	rcodeStats := make([]map[string]interface{}, 0)

	emptyResult := func() map[string]interface{} {
		return map[string]interface{}{
			"total_queries":    0,
			"blocked":          0,
			"block_rate":       0.0,
			"nxdomain_count":   0,
			"error_count":      0,
			"avg_latency_ms":   0.0,
			"p95_latency_ms":   0.0,
			"top_queried":      topQ,
			"top_blocked":      topB,
			"history":          histArr,
			"query_type_stats": typeStats,
			"rcode_stats":      rcodeStats,
		}
	}

	conn := db.Conn()
	if conn == nil {
		return emptyResult()
	}

	var whereClause string
	var args []interface{}
	var minBucket int64
	if hours > 0 {
		cutoffMs := time.Now().Add(-time.Duration(hours) * time.Hour).UnixMilli()
		minBucket = time.Now().Add(-time.Duration(hours) * time.Hour).Unix()
		whereClause = " WHERE timestamp_ms >= ?"
		args = append(args, cutoffMs)
	}

	var totalQ, totalB, nxdomainCount, errorCount int
	var avgLatency float64
	_ = conn.QueryRow(`
		SELECT
			COUNT(*),
			COALESCE(SUM(CASE WHEN action = 'BLOCKED' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN rcode = 'NXDOMAIN' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN action = 'ERROR' OR rcode = 'SERVFAIL' THEN 1 ELSE 0 END), 0),
			COALESCE(AVG(latency_ms), 0)
		FROM query_logs`+whereClause, args...).Scan(&totalQ, &totalB, &nxdomainCount, &errorCount, &avgLatency)

	// Compute exact P95 latency over the selected window.
	p95Latency := 0.0
	if rowsL, err := conn.Query("SELECT latency_ms FROM query_logs"+whereClause+" ORDER BY latency_ms ASC", args...); err == nil {
		var latencies []float64
		for rowsL.Next() {
			var lat float64
			if scanErr := rowsL.Scan(&lat); scanErr == nil {
				latencies = append(latencies, lat)
			}
		}
		_ = rowsL.Close()
		if len(latencies) > 0 {
			sort.Float64s(latencies)
			idx := int(math.Ceil(0.95*float64(len(latencies)))) - 1
			if idx < 0 {
				idx = 0
			}
			if idx >= len(latencies) {
				idx = len(latencies) - 1
			}
			p95Latency = latencies[idx]
		}
	}

	useDomainHistoryTotals := false
	if hours <= 0 {
		var dhTotal, dhBlocked int
		if err := conn.QueryRow("SELECT COALESCE(SUM(count), 0), COALESCE(SUM(blocked_count), 0) FROM domain_history").Scan(&dhTotal, &dhBlocked); err == nil && dhTotal > totalQ {
			totalQ = dhTotal
			totalB = dhBlocked
			useDomainHistoryTotals = true
		}
	}

	blockRate := 0.0
	if totalQ > 0 {
		blockRate = float64(totalB) / float64(totalQ) * 100
	}

	if useDomainHistoryTotals {
		if rowsQ, err := conn.Query("SELECT domain, count FROM domain_history ORDER BY count DESC LIMIT 10"); err == nil {
			for rowsQ.Next() {
				var dc DomainCount
				if rowsQ.Scan(&dc.Domain, &dc.Count) == nil {
					topQ = append(topQ, dc)
				}
			}
			_ = rowsQ.Close()
		}
		if rowsB, err := conn.Query("SELECT domain, blocked_count FROM domain_history WHERE blocked_count > 0 ORDER BY blocked_count DESC LIMIT 10"); err == nil {
			for rowsB.Next() {
				var dc DomainCount
				if rowsB.Scan(&dc.Domain, &dc.Count) == nil {
					topB = append(topB, dc)
				}
			}
			_ = rowsB.Close()
		}
	} else {
		if rowsQ, err := conn.Query("SELECT domain, COUNT(*) AS cnt FROM query_logs"+whereClause+" GROUP BY domain ORDER BY cnt DESC LIMIT 10", args...); err == nil {
			for rowsQ.Next() {
				var dc DomainCount
				if rowsQ.Scan(&dc.Domain, &dc.Count) == nil {
					topQ = append(topQ, dc)
				}
			}
			_ = rowsQ.Close()
		}
		blockedWhere := " WHERE action = 'BLOCKED'"
		if hours > 0 {
			blockedWhere = " WHERE timestamp_ms >= ? AND action = 'BLOCKED'"
		}
		if rowsB, err := conn.Query("SELECT domain, COUNT(*) AS cnt FROM query_logs"+blockedWhere+" GROUP BY domain ORDER BY cnt DESC LIMIT 10", args...); err == nil {
			for rowsB.Next() {
				var dc DomainCount
				if rowsB.Scan(&dc.Domain, &dc.Count) == nil {
					topB = append(topB, dc)
				}
			}
			_ = rowsB.Close()
		}
	}

	if rowsH, err := conn.Query("SELECT bucket, queries, blocked FROM time_history WHERE bucket >= ? ORDER BY bucket ASC", minBucket); err == nil {
		for rowsH.Next() {
			var bucket int64
			var q, b int
			if rowsH.Scan(&bucket, &q, &b) == nil {
				histArr = append(histArr, map[string]interface{}{
					"timestamp": bucket,
					"queries":   q,
					"blocked":   b,
				})
			}
		}
		_ = rowsH.Close()
	}

	if rowsT, err := conn.Query("SELECT type, COUNT(*) AS cnt FROM query_logs"+whereClause+" GROUP BY type ORDER BY cnt DESC LIMIT 10", args...); err == nil {
		for rowsT.Next() {
			var qtype string
			var cnt int
			if rowsT.Scan(&qtype, &cnt) == nil {
				typeStats = append(typeStats, map[string]interface{}{
					"type":  qtype,
					"count": cnt,
				})
			}
		}
		_ = rowsT.Close()
	}

	if rowsR, err := conn.Query("SELECT rcode, COUNT(*) AS cnt FROM query_logs"+whereClause+" GROUP BY rcode ORDER BY cnt DESC LIMIT 10", args...); err == nil {
		for rowsR.Next() {
			var rc string
			var cnt int
			if rowsR.Scan(&rc, &cnt) == nil {
				rcodeStats = append(rcodeStats, map[string]interface{}{
					"rcode": rc,
					"count": cnt,
				})
			}
		}
		_ = rowsR.Close()
	}

	return map[string]interface{}{
		"total_queries":    totalQ,
		"blocked":          totalB,
		"block_rate":       blockRate,
		"nxdomain_count":   nxdomainCount,
		"error_count":      errorCount,
		"avg_latency_ms":   avgLatency,
		"p95_latency_ms":   p95Latency,
		"top_queried":      topQ,
		"top_blocked":      topB,
		"history":          histArr,
		"query_type_stats": typeStats,
		"rcode_stats":      rcodeStats,
	}
}

func (s *Server) GetDomainStats(domain string) map[string]interface{} {
	var totalQ, totalB int
	conn := db.Conn()
	if conn != nil {
		_ = conn.QueryRow("SELECT count, blocked_count FROM domain_history WHERE domain = ?", domain).Scan(&totalQ, &totalB)
	}

	s.mu.RLock()
	eng := s.engine
	s.mu.RUnlock()

	isBlocked := false
	ruleTxt := ""
	listID := 0
	if eng != nil {
		isBlocked, ruleTxt, listID = eng.Check(domain, dns.TypeA)
	}

	blockRate := 0.0
	if totalQ > 0 {
		blockRate = float64(totalB) / float64(totalQ) * 100
	}

	histArr := make([]map[string]interface{}, 0)
	if conn != nil {
		rowsH, err := conn.Query("SELECT bucket, queries, blocked FROM domain_time_history WHERE domain = ? ORDER BY bucket ASC", domain)
		if err == nil {
			defer rowsH.Close()
			for rowsH.Next() {
				var bucket int64
				var q, b int
				if rowsH.Scan(&bucket, &q, &b) == nil {
					histArr = append(histArr, map[string]interface{}{
						"timestamp": bucket,
						"queries":   q,
						"blocked":   b,
					})
				}
			}
		}
	}

	return map[string]interface{}{
		"domain":     domain,
		"queries":    totalQ,
		"blocked":    totalB,
		"block_rate": blockRate,
		"history":    histArr,
		"is_blocked": isBlocked,
		"rule":       ruleTxt,
		"list_id":    listID,
	}
}

func extractClientIP(w dns.ResponseWriter) string {
	if w == nil || w.RemoteAddr() == nil {
		return "127.0.0.1"
	}
	raw := w.RemoteAddr().String()
	if host, _, err := net.SplitHostPort(raw); err == nil && host != "" {
		return host
	}
	if raw != "" {
		return raw
	}
	return "127.0.0.1"
}

func (s *Server) handleRequest(w dns.ResponseWriter, r *dns.Msg) {
	start := time.Now()
	clientIP := extractClientIP(w)

	m := new(dns.Msg)
	m.SetReply(r)
	m.Compress = false

	if len(r.Question) == 0 {
		m.Rcode = dns.RcodeFormatError
		_ = w.WriteMsg(m)
		return
	}

	q := r.Question[0]
	qtypeStr := dns.TypeToString[q.Qtype]
	if qtypeStr == "" {
		qtypeStr = fmt.Sprintf("TYPE%d", q.Qtype)
	}

	s.mu.RLock()
	eng := s.engine
	up := s.upstream
	upTimeout := s.upstreamTimeout
	s.mu.RUnlock()
	if upTimeout <= 0 {
		upTimeout = 5 * time.Second
	}

	isBlocked := false
	ruleTxt := ""
	listID := 0
	if eng != nil {
		isBlocked, ruleTxt, listID = eng.Check(q.Name, q.Qtype)
	}

	if isBlocked {
		loggedRcode := "BLOCKED"
		switch q.Qtype {
		case dns.TypeA:
			rr, _ := dns.NewRR(q.Name + " 10 IN A 0.0.0.0")
			if rr != nil {
				m.Answer = append(m.Answer, rr)
			}
		case dns.TypeAAAA:
			rr, _ := dns.NewRR(q.Name + " 10 IN AAAA ::")
			if rr != nil {
				m.Answer = append(m.Answer, rr)
			}
		default:
			m.Rcode = dns.RcodeNameError // NXDOMAIN
			loggedRcode = "NXDOMAIN"
		}

		elapsed := time.Since(start)
		s.recordQuery(clientIP, q.Name, qtypeStr, loggedRcode, "BLOCKED", elapsed, ruleTxt, listID, false, len(m.Answer))
		_ = w.WriteMsg(m)
		return
	}

	// Route to upstream
	upstreams := strings.Split(up, ",")
	var validUpstreams []string
	for _, u := range upstreams {
		u = strings.TrimSpace(u)
		if u != "" {
			validUpstreams = append(validUpstreams, u)
		}
	}
	if len(validUpstreams) == 0 {
		validUpstreams = []string{"1.1.1.1:53"}
	}

	type result struct {
		resp *dns.Msg
		err  error
	}

	resc := make(chan result, len(validUpstreams))
	for _, u := range validUpstreams {
		go func(addr string) {
			netType := "udp"
			if strings.HasSuffix(addr, ":853") {
				netType = "tcp-tls"
			}
			client := &dns.Client{
				Net:     netType,
				Timeout: upTimeout,
			}
			res, _, err := client.Exchange(r.Copy(), addr)
			resc <- result{res, err}
		}(u)
	}

	var resp *dns.Msg
	var err error
	for i := 0; i < len(validUpstreams); i++ {
		res := <-resc
		if res.err == nil && res.resp != nil {
			resp = res.resp
			err = nil
			break
		}
		err = res.err
	}

	if err != nil || resp == nil {
		m.Rcode = dns.RcodeServerFailure
		elapsed := time.Since(start)
		s.recordQuery(clientIP, q.Name, qtypeStr, "SERVFAIL", "ERROR", elapsed, "", 0, false, 0)
		_ = w.WriteMsg(m)
		return
	}

	rcodeStr := dns.RcodeToString[resp.Rcode]
	if rcodeStr == "" {
		rcodeStr = fmt.Sprintf("RCODE%d", resp.Rcode)
	}
	elapsed := time.Since(start)
	s.recordQuery(clientIP, q.Name, qtypeStr, rcodeStr, "ALLOWED", elapsed, "", 0, false, len(resp.Answer))
	_ = w.WriteMsg(resp)
}

func (s *Server) recordQuery(clientIP, domain, qtype, rcode, action string, elapsed time.Duration, rule string, listID int, cached bool, answerCount int) {
	now := time.Now().UTC()
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	latencyMs := float64(elapsed.Microseconds()) / 1000.0

	entry := LogEntry{
		ID:          s.nextLogID.Add(1),
		TimestampMs: now.UnixMilli(),
		ClientIP:    clientIP,
		Domain:      domain,
		Type:        qtype,
		Rcode:       rcode,
		Action:      action,
		Speed:       elapsed.String(),
		LatencyMs:   latencyMs,
		Seen:        now.Format(time.RFC3339),
		Rule:        rule,
		ListID:      listID,
		Cached:      cached,
		AnswerCount: answerCount,
	}

	s.appendRecentMem(entry)
	s.hub.Publish(entry)

	select {
	case s.logQueue <- entry:
	default:
		// Bounded queue is full; drop persistence rather than stalling DNS replies.
	}
}

func (s *Server) runFlusher() {
	ticker := time.NewTicker(flushInterval)
	defer ticker.Stop()

	batch := make([]LogEntry, 0, flushBatchSize)
	flushCount := 0

	drainQueue := func() {
		for {
			select {
			case entry := <-s.logQueue:
				batch = append(batch, entry)
			default:
				return
			}
		}
	}

	flushNow := func() {
		if len(batch) == 0 {
			return
		}
		s.flushBatch(batch, &flushCount)
		batch = batch[:0]
	}

	for {
		select {
		case entry := <-s.logQueue:
			batch = append(batch, entry)
			if len(batch) >= flushBatchSize {
				flushNow()
			}
		case <-ticker.C:
			flushNow()
		case done := <-s.flushCh:
			drainQueue()
			flushNow()
			close(done)
		case <-s.stopFlusher:
			drainQueue()
			flushNow()
			close(s.flusherDone)
			return
		}
	}
}

func (s *Server) flushBatch(batch []LogEntry, flushCount *int) {
	conn := db.Conn()
	if conn == nil || len(batch) == 0 {
		return
	}

	db.WriteMu.Lock()
	defer db.WriteMu.Unlock()

	tx, err := conn.Begin()
	if err != nil {
		log.Printf("Log flusher begin tx error: %v", err)
		return
	}

	stmtLog, err := tx.Prepare(`
		INSERT OR REPLACE INTO query_logs
		(id, timestamp_ms, client_ip, domain, type, rcode, action, speed, latency_ms, rule, list_id, cached, answer_count, time)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		_ = tx.Rollback()
		log.Printf("Log flusher prepare query_logs error: %v", err)
		return
	}

	type aggDelta struct {
		queries int
		blocked int
	}
	domainDeltas := make(map[string]aggDelta)
	timeDeltas := make(map[int64]aggDelta)
	type domainBucketKey struct {
		domain string
		bucket int64
	}
	domainTimeDeltas := make(map[domainBucketKey]aggDelta)

	for _, entry := range batch {
		b := 0
		if entry.Action == "BLOCKED" {
			b = 1
		}
		cachedInt := 0
		if entry.Cached {
			cachedInt = 1
		}
		if _, err := stmtLog.Exec(
			entry.ID,
			entry.TimestampMs,
			entry.ClientIP,
			entry.Domain,
			entry.Type,
			entry.Rcode,
			entry.Action,
			entry.Speed,
			entry.LatencyMs,
			entry.Rule,
			entry.ListID,
			cachedInt,
			entry.AnswerCount,
			entry.Seen,
		); err != nil {
			_ = stmtLog.Close()
			_ = tx.Rollback()
			log.Printf("Log flusher insert error: %v", err)
			return
		}

		dd := domainDeltas[entry.Domain]
		dd.queries++
		dd.blocked += b
		domainDeltas[entry.Domain] = dd

		bucket := (entry.TimestampMs / 1000 / 300) * 300
		td := timeDeltas[bucket]
		td.queries++
		td.blocked += b
		timeDeltas[bucket] = td

		dk := domainBucketKey{domain: entry.Domain, bucket: bucket}
		dtd := domainTimeDeltas[dk]
		dtd.queries++
		dtd.blocked += b
		domainTimeDeltas[dk] = dtd
	}
	_ = stmtLog.Close()

	stmtDH, err := tx.Prepare(`
		INSERT INTO domain_history (domain, count, blocked_count) VALUES (?, ?, ?)
		ON CONFLICT(domain) DO UPDATE SET count = count + excluded.count, blocked_count = blocked_count + excluded.blocked_count
	`)
	if err == nil {
		for dom, d := range domainDeltas {
			_, _ = stmtDH.Exec(dom, d.queries, d.blocked)
		}
		_ = stmtDH.Close()
	}

	stmtTH, err := tx.Prepare(`
		INSERT INTO time_history (bucket, queries, blocked) VALUES (?, ?, ?)
		ON CONFLICT(bucket) DO UPDATE SET queries = queries + excluded.queries, blocked = blocked + excluded.blocked
	`)
	if err == nil {
		for bucket, d := range timeDeltas {
			_, _ = stmtTH.Exec(bucket, d.queries, d.blocked)
		}
		_ = stmtTH.Close()
	}

	stmtDTH, err := tx.Prepare(`
		INSERT INTO domain_time_history (domain, bucket, queries, blocked) VALUES (?, ?, ?, ?)
		ON CONFLICT(domain, bucket) DO UPDATE SET queries = queries + excluded.queries, blocked = blocked + excluded.blocked
	`)
	if err == nil {
		for k, d := range domainTimeDeltas {
			_, _ = stmtDTH.Exec(k.domain, k.bucket, d.queries, d.blocked)
		}
		_ = stmtDTH.Close()
	}

	if err := tx.Commit(); err != nil {
		log.Printf("Log flusher commit error: %v", err)
		return
	}

	*flushCount++
	if *flushCount%pruneEveryNFlush == 0 {
		if _, err := conn.Exec(`
			DELETE FROM query_logs
			WHERE id <= (
				SELECT id FROM query_logs ORDER BY id DESC LIMIT 1 OFFSET ?
			)
		`, maxQueryLogRows); err != nil {
			log.Printf("Log flusher prune error: %v", err)
		}
	}
}

// Flush synchronously persists all currently queued log entries to SQLite.
func (s *Server) Flush() {
	if s.shuttingDown.Load() {
		return
	}
	done := make(chan struct{})
	select {
	case s.flushCh <- done:
		<-done
	case <-s.flusherDone:
	}
}

func (s *Server) Save() {
	s.Flush()
}
