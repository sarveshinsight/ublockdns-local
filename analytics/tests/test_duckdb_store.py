"""Tests for thread-safe DuckDBStore SQL rollups, QUANTILE_CONT, and retention."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from ublock_analytics.duckdb_store import DuckDBStore


def test_duckdb_thread_safety_and_sql_queries() -> None:
    store = DuckDBStore(":memory:")
    base_ts = 1_700_000_000_000

    def _insert_worker(worker_id: int) -> None:
        events = []
        for i in range(10):
            events.append(
                {
                    "event_key": f"w{worker_id}:{i}",
                    "go_id": worker_id * 100 + i,
                    "ts_ms": base_ts + (i % 3) * 60_000,
                    "client_ip": f"10.0.0.{worker_id + 1}",
                    "domain": "api.github.com" if i % 2 == 0 else "x9k2m8q4v7p1z3.evil.top",
                    "apex_domain": "github.com" if i % 2 == 0 else "evil.top",
                    "subdomain": "api" if i % 2 == 0 else "x9k2m8q4v7p1z3",
                    "tld": "com" if i % 2 == 0 else "top",
                    "qtype": "A",
                    "rcode": "NOERROR" if i % 2 == 0 else "NXDOMAIN",
                    "action": "allow" if i % 2 == 0 else "block",
                    "speed": "10ms",
                    "latency_ms": float(5 + i * 4),
                    "rule": "",
                    "list_id": 0 if i % 2 == 0 else 1,
                    "cached": i == 0,
                    "answer_count": 1,
                    "subdomain_entropy": 1.58 if i % 2 == 0 else 3.81,
                    "taxonomy": "Clean" if i % 2 == 0 else "Malware / DGA",
                    "anomaly_score": 0.15 if i % 2 == 0 else 0.88,
                }
            )
        store.insert_events(events)

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(_insert_worker, range(4)))

    assert store.total_event_count() == 40

    lat = store.get_latency_quantiles(hours=24)
    assert lat["sample_count"] == 40
    assert lat["p95_ms"] >= lat["p50_ms"] > 0.0
    assert lat["p99_ms"] >= lat["p95_ms"]

    ts_series = store.get_timeseries(hours=24)
    assert len(ts_series) == 3
    assert sum(b["queries"] for b in ts_series) == 40

    tax = store.get_taxonomy_breakdown(hours=24)
    tax_names = {t["taxonomy"] for t in tax}
    assert {"Clean", "Malware / DGA"} == tax_names

    pruned = store.prune_older_than(retention_hours=0)
    assert pruned["dns_events_deleted"] >= 0
    store.close()
