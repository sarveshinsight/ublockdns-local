"""End-to-end FastAPI, DuckDB, SSE, SQLite WAL hydration, and Go stream ingestor tests."""

from __future__ import annotations

import asyncio
import json
import random
import sqlite3
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from ublock_analytics.app import create_app
from ublock_analytics.config import AnalyticsConfig
from ublock_analytics.duckdb_store import DuckDBStore
from ublock_analytics.pipeline import AnalyticsPipeline
from ublock_analytics.stream_ingestor import StreamIngestor


def _test_config(tmp_path: Path, sqlite_path: str = "") -> AnalyticsConfig:
    return AnalyticsConfig(
        go_api_url="http://127.0.0.1:18080",
        stream_token="secret-stream-token",
        sqlite_path=sqlite_path,
        duckdb_path=str(tmp_path / "analytics.duckdb"),
        host="127.0.0.1",
        port=8090,
        retention_hours=168,
        retrain_interval_s=300,
        retrain_new_domains=250,
        summary_tick_s=0.5,
        disable_ingestor=True,
        nxdomain_window_s=60,
        nxdomain_baseline_windows=60,
        beacon_min_samples=6,
    )


def test_e2e_ingest_pipeline_and_all_rest_endpoints(tmp_path: Path) -> None:
    cfg = _test_config(tmp_path)
    app = create_app(cfg)
    base_ts = 1_700_000_000_000

    with TestClient(app) as client:
        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"
        assert health.json()["model_ready"] is True

        # 1. Feed 10 minutes of calm irregular browsing baseline traffic
        calm_rng = random.Random(42)
        calm_batch: list[dict] = []
        eid = 1
        calm_pool = [
            "api.github.com",
            "cdn.cloudflare.com",
            "www.wikipedia.org",
            "docs.python.org",
            "static.mozilla.org",
            "fonts.googleapis.com",
        ]
        # Irregular browsing pattern: 4 queries/min across varied normal domains
        # with bursty/uneven inter-arrival gaps so normal traffic isn't metronomic
        for m in range(10):
            win_ts = base_ts + m * 60_000
            if m in {0, 1, 4, 7, 9}:
                picks = ["api.github.com", "api.github.com", "www.wikipedia.org", "docs.python.org"]
                offs = [1_000, 4_000, 19_000, 52_000]
            else:
                picks = [calm_pool[1], calm_pool[4], calm_pool[5], calm_pool[(m + 1) % len(calm_pool)]]
                offs = sorted(calm_rng.sample(range(2_000, 56_000, 1_500), 4))
            for j, (dom, off_ms) in enumerate(zip(picks, offs)):
                calm_batch.append(
                    {
                        "id": eid,
                        "timestamp_ms": win_ts + off_ms,
                        "client_ip": "192.168.1.10",
                        "domain": dom,
                        "type": "A",
                        "rcode": "NOERROR",
                        "action": "allow",
                        "speed": "8ms",
                        "latency_ms": 8.0 + j,
                        "cached": j == 0,
                        "answer_count": 1,
                    }
                )
                eid += 1
        resp_calm = client.post("/api/ml/ingest", json=calm_batch)
        assert resp_calm.status_code == 200
        assert resp_calm.json()["ingested"] == 40
        assert resp_calm.json()["anomalies_detected"] == 0

        # 2. Feed C2 beacon (10 samples at 30s intervals with <2s jitter),
        #    DGA NXDOMAIN storm, and TXT DNS tunneling in minute 10-15
        rng = random.Random(99)
        threat_batch: list[dict] = []
        beacon_start = base_ts + 10 * 60_000
        for b in range(10):
            threat_batch.append(
                {
                    "id": eid,
                    "timestamp_ms": beacon_start + b * 30_000 + rng.randint(-1000, 1000),
                    "client_ip": "192.168.1.50",
                    "domain": "sync.c2-beacon.top",
                    "type": "A",
                    "rcode": "NOERROR",
                    "action": "allow",
                    "latency_ms": 22.0,
                    "cached": False,
                    "answer_count": 1,
                }
            )
            eid += 1

        # Step-change spike across minutes 10..12 with DGA NXDOMAINs & tunneling
        for m_off in range(3):
            spike_ts = base_ts + (10 + m_off) * 60_000
            for k in range(25):
                is_tunnel = k % 3 == 0
                dom = (
                    f"{m_off:02x}{k:02x}a4f9c2e8b10d7f3e9a1b.exfil.tunnel-test.xyz"
                    if is_tunnel
                    else f"x{k}k2m8q4v{m_off}p1z3.evil.top"
                )
                threat_batch.append(
                    {
                        "id": eid,
                        "timestamp_ms": spike_ts + k * 2_000,
                        "client_ip": "192.168.1.99",
                        "domain": dom,
                        "type": "TXT" if is_tunnel else "A",
                        "rcode": "NOERROR" if is_tunnel else "NXDOMAIN",
                        "action": "block" if not is_tunnel else "allow",
                        "latency_ms": 45.0 + k,
                        "cached": False,
                        "answer_count": 0 if not is_tunnel else 1,
                    }
                )
                eid += 1

        # Also include exact requested DGA domain
        threat_batch.append(
            {
                "id": eid,
                "timestamp_ms": base_ts + 12 * 60_000 + 55_000,
                "client_ip": "192.168.1.99",
                "domain": "x9k2m8q4v7p1z3.evil.top",
                "type": "A",
                "rcode": "NXDOMAIN",
                "action": "block",
                "latency_ms": 52.0,
                "cached": False,
                "answer_count": 0,
            }
        )

        resp_threat = client.post("/api/ml/ingest", json=threat_batch)
        assert resp_threat.status_code == 200
        body_threat = resp_threat.json()
        assert body_threat["ingested"] == len(threat_batch)
        assert body_threat["anomalies_detected"] > 0
        assert body_threat["beacons_detected"] >= 1
        assert body_threat["changepoints_detected"] >= 1

        # Verify all read endpoints
        summary = client.get("/api/ml/summary?hours=24").json()
        assert summary["total_queries"] == 40 + len(threat_batch)
        assert summary["anomaly_count"] > 0
        assert summary["active_beacon_count"] >= 1
        assert summary["changepoint_count"] >= 1
        assert summary["tunneling_count"] >= 1
        assert summary["latency_p95_ms"] >= summary["latency_p50_ms"]
        assert summary["max_nxdomain_z"] > 3.0

        anomalies = client.get("/api/ml/anomalies?limit=100&min_score=0.5").json()
        assert anomalies["count"] > 0
        assert all(a["anomaly_score"] >= 0.5 for a in anomalies["anomalies"])

        beacons = client.get("/api/ml/beacons?limit=50").json()
        assert beacons["count"] >= 1
        beacon_domains = {b["domain"] for b in beacons["beacons"]}
        assert "sync.c2-beacon.top" in beacon_domains
        sync_beacon = next(
            b for b in beacons["beacons"] if b["domain"] == "sync.c2-beacon.top"
        )
        assert sync_beacon["is_beacon"] is True
        assert sync_beacon["cv"] < 0.15

        cps = client.get("/api/ml/changepoints?hours=24&limit=50").json()
        assert cps["count"] >= 1

        clients = client.get("/api/ml/clients?limit=50").json()
        assert clients["count"] >= 3
        assert clients["clients"][0]["client_ip"] in {"192.168.1.99", "192.168.1.50"}

        taxonomy = client.get("/api/ml/taxonomy?hours=24").json()
        cats = {c["taxonomy"] for c in taxonomy["categories"]}
        assert "Clean" in cats
        assert "Malware / DGA" in cats

        latency = client.get("/api/ml/latency?hours=24").json()
        assert latency["sample_count"] == 40 + len(threat_batch)
        assert latency["p99_ms"] >= latency["p95_ms"] >= latency["p50_ms"]

        ts_resp = client.get("/api/ml/timeseries?hours=24").json()
        assert len(ts_resp["buckets"]) >= 10

        tunn = client.get("/api/ml/tunneling?limit=30").json()
        assert any(d["apex_domain"] == "tunnel-test.xyz" for d in tunn["domains"])

        dga_profile = client.get("/api/ml/features/domain/x9k2m8q4v7p1z3.evil.top").json()
        assert dga_profile["observed_in_logs"] is True
        assert dga_profile["anomaly"]["is_anomaly"] is True
        assert dga_profile["features"]["subdomain_entropy"] > 3.5

        clean_profile = client.get("/api/ml/features/domain/api.github.com").json()
        assert clean_profile["observed_in_logs"] is True
        assert clean_profile["anomaly"]["is_anomaly"] is False

        retrain = client.post("/api/ml/retrain").json()
        assert retrain["refitted"] is True
        assert retrain["is_cold_start"] is False


def test_sqlite_wal_hydration_and_go_stream_consumer(tmp_path: Path) -> None:
    # Create an authentic SQLite WAL database matching Go internal/db/db.go schema
    sqlite_file = tmp_path / "ublockdns.db"
    sconn = sqlite3.connect(str(sqlite_file))
    sconn.execute("PRAGMA journal_mode = WAL;")
    sconn.execute(
        """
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
        """
    )
    sconn.execute(
        "INSERT INTO query_logs (domain, type, action, speed, rule, list_id) VALUES (?, ?, ?, ?, ?, ?)",
        ("api.github.com", "A", "allow", "11ms", "", 0),
    )
    sconn.execute(
        "INSERT INTO query_logs (domain, type, action, speed, rule, list_id) VALUES (?, ?, ?, ?, ?, ?)",
        ("a4f9c2e8b10d7f3e.malware.xyz", "A", "block", "0ms", "||malware.xyz^", 1),
    )
    sconn.commit()
    sconn.close()

    cfg = _test_config(tmp_path, sqlite_path=str(sqlite_file))
    store = DuckDBStore(cfg.duckdb_path)
    pipeline = AnalyticsPipeline(config=cfg, store=store)

    seen_auth_headers: list[str] = []
    seen_after_ids: list[str] = []

    def _mock_handler(request: httpx.Request) -> httpx.Response:
        seen_auth_headers.append(request.headers.get("Authorization", ""))
        if request.url.path == "/api/stream/since":
            seen_after_ids.append(request.url.params.get("after_id", ""))
            return httpx.Response(
                200,
                json=[
                    {
                        "id": 101,
                        "timestamp_ms": 1_700_000_060_000,
                        "client_ip": "10.0.0.5",
                        "domain": "cdn.cloudflare.com",
                        "type": "A",
                        "rcode": "NOERROR",
                        "action": "allow",
                        "speed": "4ms",
                        "latency_ms": 4.0,
                        "cached": True,
                        "answer_count": 2,
                    }
                ],
            )
        if request.url.path == "/api/stream/queries":
            sse_payload = (
                "event: query\n"
                "id: 102\n"
                'data: {"id": 102, "timestamp_ms": 1700000120000, "client_ip": "10.0.0.8", '
                '"domain": "x9k2m8q4v7p1z3.evil.top", "type": "A", "rcode": "NXDOMAIN", '
                '"action": "block", "latency_ms": 19.5, "cached": false, "answer_count": 0}\n\n'
            )
            return httpx.Response(
                200,
                headers={"Content-Type": "text/event-stream"},
                content=sse_payload.encode("utf-8"),
            )
        return httpx.Response(404)

    async def _run_ingestor_check() -> None:
        transport = httpx.MockTransport(_mock_handler)
        async with httpx.AsyncClient(transport=transport) as mock_http:
            ingestor = StreamIngestor(config=cfg, pipeline=pipeline, http_client=mock_http)
            loaded = ingestor.hydrate_from_sqlite()
            assert loaded == 2
            # SQLite hydration must advance GO_STATE_KEY so catchup_since does not re-ingest rows 1..2.
            assert store.get_state(StreamIngestor.GO_STATE_KEY) == "2"
            caught = await ingestor.catchup_since(mock_http)
            assert caught == 1
            await ingestor._consume_sse_once(mock_http)

    asyncio.run(_run_ingestor_check())

    assert all(h == "Bearer secret-stream-token" for h in seen_auth_headers)
    assert seen_after_ids == ["2"]
    assert store.total_event_count() == 4
    assert store.get_state(StreamIngestor.SQLITE_STATE_KEY) == "2"
    assert store.get_state(StreamIngestor.GO_STATE_KEY) == "102"
    dga = store.get_domain_profile("x9k2m8q4v7p1z3.evil.top")
    assert dga is not None
    assert dga["anomaly"]["is_anomaly"] is True
    store.close()


def test_sse_ml_stream_endpoint_emits_connected_and_anomalies(tmp_path: Path) -> None:
    cfg = _test_config(tmp_path)
    app = create_app(cfg)

    with TestClient(app) as client:
        # Verify streaming response outputs connected event cleanly
        with client.stream("GET", "/api/ml/stream") as stream_resp:
            assert stream_resp.status_code == 200
            lines: list[str] = []
            for line in stream_resp.iter_lines():
                lines.append(line)
                if len(lines) >= 2:
                    break
            assert "event: connected" in lines[0]
            assert "status" in lines[1]

        # Verify pipeline SSE queue receives live anomaly broadcasts on ingest
        pipeline: AnalyticsPipeline = app.state.pipeline
        q = pipeline.subscribe_sse()
        try:
            resp = client.post(
                "/api/ml/ingest",
                json=[
                    {
                        "id": 999,
                        "timestamp_ms": 1_700_000_000_000,
                        "client_ip": "10.0.0.44",
                        "domain": "x9k2m8q4v7p1z3.evil.top",
                        "type": "A",
                        "rcode": "NXDOMAIN",
                        "action": "block",
                        "latency_ms": 33.0,
                    }
                ],
            )
            assert resp.status_code == 200
            msg = q.get_nowait()
            assert msg["event"] == "anomaly"
            assert msg["data"]["domain"] == "x9k2m8q4v7p1z3.evil.top"
        finally:
            pipeline.unsubscribe_sse(q)


def test_ingestor_enabled_resilient_when_go_unreachable_and_unseen_domain(
    tmp_path: Path,
) -> None:
    cfg = AnalyticsConfig(
        go_api_url="http://127.0.0.1:19999",
        stream_token="",
        sqlite_path="",
        duckdb_path=str(tmp_path / "analytics.duckdb"),
        host="127.0.0.1",
        port=8090,
        retention_hours=168,
        retrain_interval_s=300,
        retrain_new_domains=250,
        summary_tick_s=1.0,
        disable_ingestor=False,
        nxdomain_window_s=60,
        nxdomain_baseline_windows=60,
        beacon_min_samples=6,
    )
    app = create_app(cfg)
    with TestClient(app) as client:
        h = client.get("/health").json()
        assert h["status"] == "ok"
        assert h["ingestor_running"] is True

        unseen = client.get("/api/ml/features/domain/a4f9c2e8b10d7f3e.malware.xyz").json()
        assert unseen["observed_in_logs"] is False
        assert unseen["anomaly"]["is_anomaly"] is True
        assert unseen["taxonomy"] == "Malware / DGA"

        # Verify bounded memory pruning caps both seen_domains and domain_timestamps cleanly.
        pipeline: AnalyticsPipeline = app.state.pipeline
        for i in range(12):
            pipeline.seen_domains[f"d{i}.example.com"] = 1_700_000_000_000 + i
            pipeline._get_domain_ts_deque(f"d{i}.example.com").append(1_700_000_000_000 + i)
        pruned = pipeline.prune_memory(max_seen_domains=5, max_domain_deques=4, max_age_hours=1)
        assert len(pipeline.seen_domains) == 5
        assert len(pipeline.domain_timestamps) == 4
        assert pruned["removed_seen"] >= 7

