package resolver

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/ugzv/ublockdnsclient/internal/config"
	"github.com/ugzv/ublockdnsclient/internal/db"
	"github.com/ugzv/ublockdnsclient/internal/filtering"
)

func TestGetRecentQueriesNullScanAndFiltering(t *testing.T) {
	dir := t.TempDir()
	if err := db.InitDB(dir); err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// Insert rows with NULL rule and NULL list_id to verify no []byte panic.
	_, err := db.DB.Exec(`
		INSERT INTO query_logs (timestamp_ms, client_ip, domain, type, rcode, action, speed, latency_ms, rule, list_id, cached, answer_count, time)
		VALUES
			(?, '10.0.0.5', 'ads.example.com', 'A', 'BLOCKED', 'BLOCKED', '1ms', 1.2, NULL, NULL, 0, 1, '2026-01-01T00:00:00Z'),
			(?, '10.0.0.6', 'ok.example.com', 'AAAA', 'NOERROR', 'ALLOWED', '5ms', 5.4, '', 0, 0, 1, '2026-01-01T00:00:01Z'),
			(?, '10.0.0.7', 'fail.example.com', 'A', 'SERVFAIL', 'ERROR', '20ms', 20.1, '', 0, 0, 0, '2026-01-01T00:00:02Z')
	`, time.Now().UnixMilli(), time.Now().UnixMilli(), time.Now().UnixMilli())
	if err != nil {
		t.Fatal(err)
	}

	srv := NewServer("127.0.0.1:0", "1.1.1.1:53", nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer func() {
		_ = srv.Shutdown(ctx)
		cancel()
	}()

	all := srv.GetRecentQueries()
	if len(all) != 3 {
		t.Fatalf("expected 3 logs, got %d", len(all))
	}

	blocked := srv.GetRecentQueriesFiltered(10, "BLOCKED", "", "")
	if len(blocked) != 1 || blocked[0].Domain != "ads.example.com" || blocked[0].Rule != "" {
		t.Fatalf("unexpected filtered blocked logs: %+v", blocked)
	}

	errorsOnly := srv.GetRecentQueriesFiltered(10, "", "SERVFAIL", "fail")
	if len(errorsOnly) != 1 || errorsOnly[0].Action != "ERROR" {
		t.Fatalf("unexpected filtered error logs: %+v", errorsOnly)
	}

	stats := srv.GetStats(24)
	if stats["total_queries"] != 3 || stats["blocked"] != 1 || stats["error_count"] != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	if stats["p95_latency_ms"].(float64) < 5.0 {
		t.Fatalf("unexpected p95_latency_ms: %v", stats["p95_latency_ms"])
	}
}

func TestDNSUDPAndTCPEnrichedLoggingSSEAndSince(t *testing.T) {
	dir := t.TempDir()
	if err := db.InitDB(dir); err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// Seed a test blocklist in master dir.
	masterDir := filepath.Join(dir, "master")
	if err := os.MkdirAll(masterDir, 0755); err != nil {
		t.Fatal(err)
	}
	listURL := config.Catalog[0].URL
	if err := os.WriteFile(filepath.Join(masterDir, fmt.Sprintf("list_%s.txt", config.ListFileHash(listURL))), []byte("0.0.0.0 blocked.test\n"), 0644); err != nil {
		t.Fatal(err)
	}
	lists, err := filtering.RouteActiveLists(dir, []string{listURL}, []string{listURL})
	if err != nil {
		t.Fatal(err)
	}
	eng, err := filtering.NewEngine(dir, lists, []string{"@@||allowed-override.test^"})
	if err != nil {
		t.Fatal(err)
	}

	// Start mock upstream UDP DNS server.
	upPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upAddr := upPC.LocalAddr().String()
	upMux := dns.NewServeMux()
	upMux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		if len(r.Question) > 0 && r.Question[0].Name == "nx.test." {
			m.Rcode = dns.RcodeNameError
		} else {
			rr, _ := dns.NewRR(r.Question[0].Name + " 60 IN A 93.184.216.34")
			if rr != nil {
				m.Answer = append(m.Answer, rr)
			}
		}
		_ = w.WriteMsg(m)
	})
	upSrv := &dns.Server{PacketConn: upPC, Handler: upMux}
	go func() { _ = upSrv.ActivateAndServe() }()
	defer upSrv.Shutdown()

	srv := NewServer("127.0.0.1:0", upAddr, eng)
	srv.SetDataDir(dir)
	subCh := srv.Subscribe()
	defer srv.Unsubscribe(subCh)

	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()

	// Wait for bound port.
	var dnsAddr string
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if a := srv.BoundAddr(); a != "127.0.0.1:0" {
			dnsAddr = a
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if dnsAddr == "" {
		t.Fatal("DNS server failed to bind")
	}

	// 1. Blocked A query over UDP.
	udpClient := &dns.Client{Net: "udp4", Timeout: 2 * time.Second}
	q1 := new(dns.Msg)
	q1.SetQuestion("blocked.test.", dns.TypeA)
	r1, _, err := udpClient.Exchange(q1, dnsAddr)
	if err != nil || r1 == nil || len(r1.Answer) != 1 {
		t.Fatalf("blocked UDP query failed: r=%v err=%v", r1, err)
	}

	// 2. Allowed query over TCP (verifies dual udp4+tcp4 listener).
	tcpClient := &dns.Client{Net: "tcp4", Timeout: 2 * time.Second}
	q2 := new(dns.Msg)
	q2.SetQuestion("good.test.", dns.TypeA)
	r2, _, err := tcpClient.Exchange(q2, dnsAddr)
	if err != nil || r2 == nil || r2.Rcode != dns.RcodeSuccess || len(r2.Answer) != 1 {
		t.Fatalf("allowed TCP query failed: r=%v err=%v", r2, err)
	}

	// 3. Blocked non-A/AAAA query -> NXDOMAIN.
	q3 := new(dns.Msg)
	q3.SetQuestion("blocked.test.", dns.TypeTXT)
	r3, _, err := udpClient.Exchange(q3, dnsAddr)
	if err != nil || r3 == nil || r3.Rcode != dns.RcodeNameError {
		t.Fatalf("blocked TXT query expected NXDOMAIN: r=%v err=%v", r3, err)
	}

	// Verify SSE hub received all 3 entries in real time with monotonic IDs.
	var events []LogEntry
	for i := 0; i < 3; i++ {
		select {
		case ev := <-subCh:
			events = append(events, ev)
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for SSE event %d", i)
		}
	}
	if events[0].Action != "BLOCKED" || events[0].Rcode != "BLOCKED" || events[0].ListID != 1 || events[0].ClientIP != "127.0.0.1" {
		t.Fatalf("unexpected event[0]: %+v", events[0])
	}
	if events[1].Action != "ALLOWED" || events[1].Rcode != "NOERROR" || events[1].AnswerCount != 1 {
		t.Fatalf("unexpected event[1]: %+v", events[1])
	}
	if events[2].Action != "BLOCKED" || events[2].Rcode != "NXDOMAIN" || events[2].AnswerCount != 0 {
		t.Fatalf("unexpected event[2]: %+v", events[2])
	}

	// Verify GetLogsSince before and after Flush().
	sinceBefore := srv.GetLogsSince(events[0].ID, 10)
	if len(sinceBefore) != 2 || sinceBefore[0].ID != events[1].ID || sinceBefore[1].ID != events[2].ID {
		t.Fatalf("unexpected GetLogsSince before flush: %+v", sinceBefore)
	}

	srv.Flush()

	sinceAfter := srv.GetLogsSince(events[0].ID, 10)
	if len(sinceAfter) != 2 || sinceAfter[0].ID != events[1].ID || sinceAfter[1].ID != events[2].ID {
		t.Fatalf("unexpected GetLogsSince after flush: %+v", sinceAfter)
	}

	// Verify upstream failure logs ERROR + SERVFAIL.
	deadPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadPC.LocalAddr().String()
	_ = deadPC.Close()

	srv.SetUpstream(deadAddr)
	srv.SetUpstreamTimeout(300 * time.Millisecond)
	q4 := new(dns.Msg)
	q4.SetQuestion("down.test.", dns.TypeA)
	r4, _, err := udpClient.Exchange(q4, dnsAddr)
	if err != nil || r4 == nil || r4.Rcode != dns.RcodeServerFailure {
		t.Fatalf("expected SERVFAIL on dead upstream: r=%v err=%v", r4, err)
	}

	shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutCtx); err != nil {
		t.Fatalf("Shutdown failed: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("ListenAndServe returned unexpected error: %v", err)
	}

	// Shutdown must have flushed event 4 to SQLite.
	all := srv.GetRecentQueries()
	if len(all) != 4 || all[0].Action != "ERROR" || all[0].Rcode != "SERVFAIL" {
		t.Fatalf("expected flushed ERROR/SERVFAIL entry after Shutdown, got: %+v", all)
	}
}
