"""Thread-safe DuckDB persistence and SQL analytics engine."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any

import duckdb


class DuckDBStore:
    """Thread-safe DuckDB wrapper for DNS telemetry, ML features, alerts, and change-points."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self.db_path = db_path
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = duckdb.connect(db_path)
        self._conn.execute("SET memory_limit='128MB'; SET threads=2;")
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS dns_events (
                    event_key VARCHAR PRIMARY KEY,
                    go_id BIGINT,
                    ts_ms BIGINT,
                    ts_bucket BIGINT,
                    client_ip VARCHAR,
                    domain VARCHAR,
                    apex_domain VARCHAR,
                    subdomain VARCHAR,
                    tld VARCHAR,
                    qtype VARCHAR,
                    rcode VARCHAR,
                    action VARCHAR,
                    speed VARCHAR,
                    latency_ms DOUBLE,
                    rule VARCHAR,
                    list_id INTEGER,
                    cached BOOLEAN,
                    answer_count INTEGER,
                    subdomain_entropy DOUBLE,
                    taxonomy VARCHAR,
                    anomaly_score DOUBLE
                );

                CREATE TABLE IF NOT EXISTS domain_features (
                    domain VARCHAR PRIMARY KEY,
                    apex_domain VARCHAR,
                    subdomain VARCHAR,
                    tld VARCHAR,
                    subdomain_entropy DOUBLE,
                    longest_label_entropy DOUBLE,
                    subdomain_len INTEGER,
                    label_count INTEGER,
                    max_label_len INTEGER,
                    digit_ratio DOUBLE,
                    hex_ratio DOUBLE,
                    vowel_ratio DOUBLE,
                    max_consonant_run INTEGER,
                    is_punycode BOOLEAN,
                    base_encoding_score DOUBLE,
                    tld_risk_weight DOUBLE,
                    nxdomain_z DOUBLE,
                    beacon_score DOUBLE,
                    is_beacon BOOLEAN,
                    mean_interval_s DOUBLE,
                    cv DOUBLE,
                    regularity DOUBLE,
                    beacon_samples INTEGER,
                    tunneling_score DOUBLE,
                    txt_ratio DOUBLE,
                    qpm_z DOUBLE,
                    anomaly_score DOUBLE,
                    is_anomaly BOOLEAN,
                    severity VARCHAR,
                    reasons_json VARCHAR,
                    taxonomy VARCHAR,
                    query_count BIGINT,
                    blocked_count BIGINT,
                    nxdomain_count BIGINT,
                    first_seen_ms BIGINT,
                    last_seen_ms BIGINT
                );

                CREATE TABLE IF NOT EXISTS anomaly_alerts (
                    alert_id VARCHAR PRIMARY KEY,
                    ts_ms BIGINT,
                    domain VARCHAR,
                    apex_domain VARCHAR,
                    client_ip VARCHAR,
                    anomaly_score DOUBLE,
                    severity VARCHAR,
                    taxonomy VARCHAR,
                    reasons_json VARCHAR,
                    alert_type VARCHAR
                );

                CREATE TABLE IF NOT EXISTS changepoint_events (
                    cp_id VARCHAR PRIMARY KEY,
                    ts_ms BIGINT,
                    metric VARCHAR,
                    detector VARCHAR,
                    baseline_mean DOUBLE,
                    observed_mean DOUBLE,
                    delta_pct DOUBLE,
                    confidence DOUBLE
                );

                CREATE TABLE IF NOT EXISTS ingestor_state (
                    key VARCHAR PRIMARY KEY,
                    value VARCHAR,
                    updated_at_ms BIGINT
                );
                """
            )

    def close(self) -> None:
        """Close the underlying DuckDB connection."""
        with self._lock:
            self._conn.close()

    def _reference_now_ms(self) -> int:
        now_ms = int(time.time() * 1000)
        row = self._conn.execute("SELECT MAX(ts_ms) FROM dns_events").fetchone()
        max_ts = int(row[0]) if row and row[0] is not None else 0
        # If stored data is purely historical/synthetic (> 7 days away from wall clock),
        # anchor relative windows to max_ts so replay queries remain meaningful.
        if max_ts > 0 and (max_ts > now_ms or (now_ms - max_ts) > 7 * 86_400_000):
            return max_ts
        return now_ms

    def get_state(self, key: str) -> str | None:
        """Read persisted ingestor state value by key."""
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM ingestor_state WHERE key = ?", [key]
            ).fetchone()
            return str(row[0]) if row else None

    def set_state(self, key: str, value: str) -> None:
        """Persist ingestor state key/value pair."""
        now_ms = int(time.time() * 1000)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO ingestor_state (key, value, updated_at_ms)
                VALUES (?, ?, ?)
                ON CONFLICT (key) DO UPDATE SET
                    value = excluded.value,
                    updated_at_ms = excluded.updated_at_ms
                """,
                [key, str(value), now_ms],
            )

    def insert_events(self, events: list[dict[str, Any]]) -> int:
        """Batch insert enriched DNS events into DuckDB idempotently."""
        if not events:
            return 0
        rows = [
            (
                e["event_key"],
                int(e.get("go_id", 0)),
                int(e["ts_ms"]),
                int((int(e["ts_ms"]) // 60_000) * 60_000),
                str(e.get("client_ip", "127.0.0.1")),
                str(e["domain"]),
                str(e.get("apex_domain", "")),
                str(e.get("subdomain", "")),
                str(e.get("tld", "")),
                str(e.get("qtype", "A")),
                str(e.get("rcode", "NOERROR")),
                str(e.get("action", "allow")),
                str(e.get("speed", "")),
                float(e.get("latency_ms", 0.0)),
                str(e.get("rule", "")),
                int(e.get("list_id", 0)),
                bool(e.get("cached", False)),
                int(e.get("answer_count", 0)),
                float(e.get("subdomain_entropy", 0.0)),
                str(e.get("taxonomy", "Clean")),
                float(e.get("anomaly_score", 0.0)),
            )
            for e in events
        ]
        with self._lock:
            self._conn.execute("BEGIN TRANSACTION")
            try:
                self._conn.executemany(
                    """
                    INSERT INTO dns_events (
                        event_key, go_id, ts_ms, ts_bucket, client_ip, domain,
                        apex_domain, subdomain, tld, qtype, rcode, action, speed,
                        latency_ms, rule, list_id, cached, answer_count,
                        subdomain_entropy, taxonomy, anomaly_score
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT (event_key) DO NOTHING
                    """,
                    rows,
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return len(rows)

    def upsert_domain_features(self, records: list[dict[str, Any]]) -> int:
        """Batch upsert per-domain feature vectors, beacon metrics, and ML scores."""
        if not records:
            return 0
        rows = [
            (
                str(r["domain"]),
                str(r["apex_domain"]),
                str(r["subdomain"]),
                str(r["tld"]),
                float(r["subdomain_entropy"]),
                float(r["longest_label_entropy"]),
                int(r["subdomain_len"]),
                int(r["label_count"]),
                int(r["max_label_len"]),
                float(r["digit_ratio"]),
                float(r["hex_ratio"]),
                float(r["vowel_ratio"]),
                int(r["max_consonant_run"]),
                bool(r["is_punycode"]),
                float(r["base_encoding_score"]),
                float(r["tld_risk_weight"]),
                float(r.get("nxdomain_z", 0.0)),
                float(r.get("beacon_score", 0.0)),
                bool(r.get("is_beacon", False)),
                float(r.get("mean_interval_s", 0.0)),
                float(r.get("cv", 1.0)),
                float(r.get("regularity", 0.0)),
                int(r.get("beacon_samples", 0)),
                float(r.get("tunneling_score", 0.0)),
                float(r.get("txt_ratio", 0.0)),
                float(r.get("qpm_z", 0.0)),
                float(r.get("anomaly_score", 0.0)),
                bool(r.get("is_anomaly", False)),
                str(r.get("severity", "low")),
                json.dumps(r.get("reasons", [])),
                str(r.get("taxonomy", "Clean")),
                int(r.get("query_count", 1)),
                int(r.get("blocked_count", 0)),
                int(r.get("nxdomain_count", 0)),
                int(r["first_seen_ms"]),
                int(r["last_seen_ms"]),
            )
            for r in records
        ]
        with self._lock:
            self._conn.execute("BEGIN TRANSACTION")
            try:
                self._conn.executemany(
                    """
                    INSERT INTO domain_features (
                        domain, apex_domain, subdomain, tld, subdomain_entropy,
                        longest_label_entropy, subdomain_len, label_count, max_label_len,
                        digit_ratio, hex_ratio, vowel_ratio, max_consonant_run,
                        is_punycode, base_encoding_score, tld_risk_weight, nxdomain_z,
                        beacon_score, is_beacon, mean_interval_s, cv, regularity,
                        beacon_samples, tunneling_score, txt_ratio, qpm_z,
                        anomaly_score, is_anomaly, severity, reasons_json, taxonomy,
                        query_count, blocked_count, nxdomain_count,
                        first_seen_ms, last_seen_ms
                    )
                    VALUES (
                        ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                        ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                    )
                    ON CONFLICT (domain) DO UPDATE SET
                        nxdomain_z = excluded.nxdomain_z,
                        beacon_score = GREATEST(domain_features.beacon_score, excluded.beacon_score),
                        is_beacon = domain_features.is_beacon OR excluded.is_beacon,
                        mean_interval_s = CASE
                            WHEN excluded.beacon_samples >= domain_features.beacon_samples
                            THEN excluded.mean_interval_s
                            ELSE domain_features.mean_interval_s
                        END,
                        cv = CASE
                            WHEN excluded.beacon_samples >= domain_features.beacon_samples
                            THEN excluded.cv
                            ELSE domain_features.cv
                        END,
                        regularity = CASE
                            WHEN excluded.beacon_samples >= domain_features.beacon_samples
                            THEN excluded.regularity
                            ELSE domain_features.regularity
                        END,
                        beacon_samples = GREATEST(domain_features.beacon_samples, excluded.beacon_samples),
                        tunneling_score = excluded.tunneling_score,
                        txt_ratio = excluded.txt_ratio,
                        qpm_z = excluded.qpm_z,
                        anomaly_score = excluded.anomaly_score,
                        is_anomaly = excluded.is_anomaly,
                        severity = excluded.severity,
                        reasons_json = excluded.reasons_json,
                        taxonomy = excluded.taxonomy,
                        query_count = domain_features.query_count + excluded.query_count,
                        blocked_count = domain_features.blocked_count + excluded.blocked_count,
                        nxdomain_count = domain_features.nxdomain_count + excluded.nxdomain_count,
                        first_seen_ms = LEAST(domain_features.first_seen_ms, excluded.first_seen_ms),
                        last_seen_ms = GREATEST(domain_features.last_seen_ms, excluded.last_seen_ms)
                    """,
                    rows,
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return len(rows)

    def insert_anomaly_alerts(self, alerts: list[dict[str, Any]]) -> int:
        """Persist anomaly alert rows idempotently."""
        if not alerts:
            return 0
        rows = [
            (
                str(a["alert_id"]),
                int(a["ts_ms"]),
                str(a["domain"]),
                str(a.get("apex_domain", "")),
                str(a.get("client_ip", "127.0.0.1")),
                float(a["anomaly_score"]),
                str(a["severity"]),
                str(a.get("taxonomy", "Clean")),
                json.dumps(a.get("reasons", [])),
                str(a.get("alert_type", "anomaly")),
            )
            for a in alerts
        ]
        with self._lock:
            self._conn.execute("BEGIN TRANSACTION")
            try:
                self._conn.executemany(
                    """
                    INSERT INTO anomaly_alerts (
                        alert_id, ts_ms, domain, apex_domain, client_ip,
                        anomaly_score, severity, taxonomy, reasons_json, alert_type
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT (alert_id) DO NOTHING
                    """,
                    rows,
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return len(rows)

    def insert_changepoints(self, events: list[dict[str, Any]]) -> int:
        """Persist change-point detection events idempotently."""
        if not events:
            return 0
        rows = [
            (
                str(e["cp_id"]),
                int(e["ts_ms"]),
                str(e["metric"]),
                str(e["detector"]),
                float(e["baseline_mean"]),
                float(e["observed_mean"]),
                float(e["delta_pct"]),
                float(e["confidence"]),
            )
            for e in events
        ]
        with self._lock:
            self._conn.execute("BEGIN TRANSACTION")
            try:
                self._conn.executemany(
                    """
                    INSERT INTO changepoint_events (
                        cp_id, ts_ms, metric, detector,
                        baseline_mean, observed_mean, delta_pct, confidence
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT (cp_id) DO NOTHING
                    """,
                    rows,
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return len(rows)

    def get_timeseries(self, hours: int = 24) -> list[dict[str, Any]]:
        """Return minute-bucketed time-series rollups for queries, blocked, NXDOMAIN, anomalies, entropy."""
        with self._lock:
            ref_ms = self._reference_now_ms()
            cutoff = ref_ms - max(1, hours) * 3_600_000
            rows = self._conn.execute(
                """
                SELECT
                    ts_bucket,
                    COUNT(*) AS queries,
                    SUM(CASE WHEN LOWER(action) LIKE '%block%' OR LOWER(action) LIKE '%deny%' THEN 1 ELSE 0 END) AS blocked,
                    SUM(CASE WHEN rcode = 'NXDOMAIN' THEN 1 ELSE 0 END) AS nxdomain,
                    SUM(CASE WHEN anomaly_score >= 0.55 THEN 1 ELSE 0 END) AS anomaly_hits,
                    COALESCE(AVG(subdomain_entropy), 0.0) AS mean_entropy
                FROM dns_events
                WHERE ts_ms >= ?
                GROUP BY ts_bucket
                ORDER BY ts_bucket ASC
                """,
                [cutoff],
            ).fetchall()
        return [
            {
                "ts_ms": int(r[0]),
                "queries": int(r[1]),
                "blocked": int(r[2]),
                "nxdomain": int(r[3]),
                "anomaly_hits": int(r[4]),
                "mean_entropy": round(float(r[5]), 4),
            }
            for r in rows
        ]

    def top_entropy_domains(self, limit: int = 30) -> list[dict[str, Any]]:
        """Return highest-entropy observed domains."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT domain, apex_domain, subdomain_entropy, longest_label_entropy,
                       anomaly_score, taxonomy, query_count, last_seen_ms
                FROM domain_features
                ORDER BY subdomain_entropy DESC, anomaly_score DESC
                LIMIT ?
                """,
                [max(1, limit)],
            ).fetchall()
        return [
            {
                "domain": r[0],
                "apex_domain": r[1],
                "subdomain_entropy": round(float(r[2]), 4),
                "longest_label_entropy": round(float(r[3]), 4),
                "anomaly_score": round(float(r[4]), 4),
                "taxonomy": r[5],
                "query_count": int(r[6]),
                "last_seen_ms": int(r[7]),
            }
            for r in rows
        ]

    def top_tunneling_apex(self, limit: int = 30) -> list[dict[str, Any]]:
        """Return apex domains ranked by tunneling score and subdomain uniqueness."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT
                    e.apex_domain,
                    COUNT(*) AS total_queries,
                    COUNT(DISTINCT NULLIF(e.subdomain, '')) AS unique_subdomains,
                    CAST(COUNT(DISTINCT NULLIF(e.subdomain, '')) AS DOUBLE) / COUNT(*) AS unique_subdomain_ratio,
                    SUM(LENGTH(e.subdomain)) AS total_subdomain_bytes,
                    AVG(LENGTH(e.subdomain)) AS mean_subdomain_len,
                    AVG(e.subdomain_entropy) AS mean_subdomain_entropy,
                    SUM(CASE WHEN e.qtype IN ('TXT', 'NULL', 'CNAME', 'MX', 'SRV', 'ANY') THEN 1 ELSE 0 END) * 1.0 / COUNT(*) AS tunnel_record_ratio,
                    COALESCE(MAX(df.tunneling_score), 0.0) AS tunneling_score
                FROM dns_events e
                LEFT JOIN domain_features df ON df.domain = e.domain
                WHERE e.apex_domain != ''
                GROUP BY e.apex_domain
                ORDER BY tunneling_score DESC, unique_subdomains DESC, total_subdomain_bytes DESC
                LIMIT ?
                """,
                [max(1, limit)],
            ).fetchall()
        return [
            {
                "apex_domain": r[0],
                "total_queries": int(r[1]),
                "unique_subdomains": int(r[2]),
                "unique_subdomain_ratio": round(float(r[3]), 4),
                "total_subdomain_bytes": int(r[4] or 0),
                "mean_subdomain_len": round(float(r[5] or 0.0), 2),
                "mean_subdomain_entropy": round(float(r[6] or 0.0), 4),
                "tunnel_record_ratio": round(float(r[7] or 0.0), 4),
                "tunneling_score": round(float(r[8] or 0.0), 4),
                "is_tunneling_suspected": float(r[8] or 0.0) >= 0.58,
            }
            for r in rows
        ]

    def get_anomalies(
        self, limit: int = 100, min_score: float = 0.5
    ) -> list[dict[str, Any]]:
        """Return recent anomaly alerts filtered by minimum score."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT alert_id, ts_ms, domain, apex_domain, client_ip,
                       anomaly_score, severity, taxonomy, reasons_json, alert_type
                FROM anomaly_alerts
                WHERE anomaly_score >= ?
                ORDER BY ts_ms DESC, anomaly_score DESC
                LIMIT ?
                """,
                [float(min_score), max(1, limit)],
            ).fetchall()
            if rows or min_score >= 0.5:
                return [
                    {
                        "alert_id": r[0],
                        "ts_ms": int(r[1]),
                        "domain": r[2],
                        "apex_domain": r[3],
                        "client_ip": r[4],
                        "anomaly_score": round(float(r[5]), 4),
                        "severity": r[6],
                        "taxonomy": r[7],
                        "reasons": json.loads(r[8] or "[]"),
                        "alert_type": r[9],
                    }
                    for r in rows
                ]
            # Fallback to domain_features when caller inspects lower-threshold scores
            df_rows = self._conn.execute(
                """
                SELECT last_seen_ms, domain, apex_domain, anomaly_score,
                       severity, taxonomy, reasons_json
                FROM domain_features
                WHERE anomaly_score >= ?
                ORDER BY anomaly_score DESC, last_seen_ms DESC
                LIMIT ?
                """,
                [float(min_score), max(1, limit)],
            ).fetchall()
        return [
            {
                "alert_id": f"domain:{r[1]}",
                "ts_ms": int(r[0]),
                "domain": r[1],
                "apex_domain": r[2],
                "client_ip": "multiple",
                "anomaly_score": round(float(r[3]), 4),
                "severity": r[4],
                "taxonomy": r[5],
                "reasons": json.loads(r[6] or "[]"),
                "alert_type": "domain_score",
            }
            for r in df_rows
        ]

    def get_beacons(self, limit: int = 50) -> list[dict[str, Any]]:
        """Return detected C2 beaconing domains."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT domain, apex_domain, beacon_score, is_beacon, mean_interval_s,
                       cv, regularity, beacon_samples, anomaly_score, taxonomy,
                       first_seen_ms, last_seen_ms
                FROM domain_features
                WHERE is_beacon = TRUE OR beacon_score >= 0.72
                ORDER BY is_beacon DESC, beacon_score DESC, beacon_samples DESC
                LIMIT ?
                """,
                [max(1, limit)],
            ).fetchall()
        return [
            {
                "domain": r[0],
                "apex_domain": r[1],
                "beacon_score": round(float(r[2]), 4),
                "is_beacon": bool(r[3]),
                "mean_interval_s": round(float(r[4]), 4),
                "cv": round(float(r[5]), 6),
                "regularity": round(float(r[6]), 4),
                "sample_count": int(r[7]),
                "anomaly_score": round(float(r[8]), 4),
                "taxonomy": r[9],
                "first_seen_ms": int(r[10]),
                "last_seen_ms": int(r[11]),
            }
            for r in rows
        ]

    def get_changepoints(
        self, hours: int = 24, limit: int = 50
    ) -> list[dict[str, Any]]:
        """Return recent online change-point detection events."""
        with self._lock:
            now_ms = int(time.time() * 1000)
            row = self._conn.execute(
                "SELECT MAX(ts_ms) FROM changepoint_events"
            ).fetchone()
            max_cp = int(row[0]) if row and row[0] is not None else 0
            ref_ms = (
                max_cp
                if (max_cp > 0 and (max_cp > now_ms or (now_ms - max_cp) > 7 * 86_400_000))
                else now_ms
            )
            cutoff = ref_ms - max(1, hours) * 3_600_000
            rows = self._conn.execute(
                """
                SELECT cp_id, ts_ms, metric, detector, baseline_mean,
                       observed_mean, delta_pct, confidence
                FROM changepoint_events
                WHERE ts_ms >= ?
                ORDER BY ts_ms DESC, confidence DESC
                LIMIT ?
                """,
                [cutoff, max(1, limit)],
            ).fetchall()
        return [
            {
                "cp_id": r[0],
                "ts_ms": int(r[1]),
                "metric": r[2],
                "detector": r[3],
                "baseline_mean": round(float(r[4]), 4),
                "observed_mean": round(float(r[5]), 4),
                "delta_pct": round(float(r[6]), 2),
                "confidence": round(float(r[7]), 4),
            }
            for r in rows
        ]

    def get_clients(self, limit: int = 50) -> list[dict[str, Any]]:
        """Return per-client risk profiles ranked by risk score."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT
                    e.client_ip,
                    COUNT(*) AS query_count,
                    SUM(CASE WHEN LOWER(e.action) LIKE '%block%' OR LOWER(e.action) LIKE '%deny%' THEN 1 ELSE 0 END) AS blocked_count,
                    SUM(CASE WHEN e.rcode = 'NXDOMAIN' THEN 1 ELSE 0 END) AS nxdomain_count,
                    COALESCE(AVG(e.subdomain_entropy), 0.0) AS mean_entropy,
                    COUNT(DISTINCT CASE WHEN df.is_beacon THEN e.domain END) AS active_beacon_count,
                    COUNT(DISTINCT CASE WHEN e.anomaly_score >= 0.65 THEN e.domain END) AS high_risk_domain_count,
                    COALESCE(MAX(e.anomaly_score), 0.0) AS max_domain_risk,
                    MAX(e.ts_ms) AS last_seen_ms
                FROM dns_events e
                LEFT JOIN domain_features df ON df.domain = e.domain
                GROUP BY e.client_ip
                ORDER BY max_domain_risk DESC, active_beacon_count DESC, query_count DESC
                LIMIT ?
                """,
                [max(1, limit)],
            ).fetchall()

        results: list[dict[str, Any]] = []
        for r in rows:
            q_cnt = max(1, int(r[1]))
            blocked = int(r[2])
            nxd = int(r[3])
            mean_ent = float(r[4])
            beacons = int(r[5])
            high_risk_cnt = int(r[6])
            max_risk = float(r[7])

            block_rate = blocked / q_cnt
            nxd_ratio = nxd / q_cnt
            ent_norm = min(1.0, max(0.0, (mean_ent - 1.8) / 2.0))
            beacon_factor = min(1.0, beacons / 2.0)
            risk_score = min(
                1.0,
                max(
                    0.0,
                    0.25 * nxd_ratio
                    + 0.25 * max_risk
                    + 0.20 * beacon_factor
                    + 0.15 * ent_norm
                    + 0.15 * block_rate,
                ),
            )
            results.append(
                {
                    "client_ip": r[0],
                    "query_count": int(r[1]),
                    "blocked_count": blocked,
                    "block_rate": round(block_rate, 4),
                    "nxdomain_count": nxd,
                    "nxdomain_ratio": round(nxd_ratio, 4),
                    "mean_entropy": round(mean_ent, 4),
                    "active_beacon_count": beacons,
                    "high_risk_domain_count": high_risk_cnt,
                    "max_domain_risk": round(max_risk, 4),
                    "risk_score": round(risk_score, 4),
                    "last_seen_ms": int(r[8]),
                }
            )
        results.sort(key=lambda c: (c["risk_score"], c["query_count"]), reverse=True)
        return results

    def get_taxonomy_breakdown(self, hours: int = 24) -> list[dict[str, Any]]:
        """Return query & unique-domain counts grouped by threat taxonomy."""
        with self._lock:
            ref_ms = self._reference_now_ms()
            cutoff = ref_ms - max(1, hours) * 3_600_000
            rows = self._conn.execute(
                """
                SELECT
                    taxonomy,
                    COUNT(*) AS query_count,
                    COUNT(DISTINCT domain) AS unique_domains,
                    COALESCE(AVG(anomaly_score), 0.0) AS mean_anomaly_score
                FROM dns_events
                WHERE ts_ms >= ?
                GROUP BY taxonomy
                ORDER BY query_count DESC
                """,
                [cutoff],
            ).fetchall()
        total_q = sum(int(r[1]) for r in rows) or 1
        return [
            {
                "taxonomy": r[0],
                "query_count": int(r[1]),
                "share": round(int(r[1]) / total_q, 4),
                "unique_domains": int(r[2]),
                "mean_anomaly_score": round(float(r[3]), 4),
            }
            for r in rows
        ]

    def get_latency_quantiles(self, hours: int = 24) -> dict[str, Any]:
        """Compute latency p50/p95/p99 via DuckDB QUANTILE_CONT plus cache & SERVFAIL stats."""
        with self._lock:
            ref_ms = self._reference_now_ms()
            cutoff = ref_ms - max(1, hours) * 3_600_000
            row = self._conn.execute(
                """
                SELECT
                    COUNT(*) AS sample_count,
                    COALESCE(QUANTILE_CONT(latency_ms, 0.50), 0.0) AS p50_ms,
                    COALESCE(QUANTILE_CONT(latency_ms, 0.95), 0.0) AS p95_ms,
                    COALESCE(QUANTILE_CONT(latency_ms, 0.99), 0.0) AS p99_ms,
                    COALESCE(AVG(latency_ms), 0.0) AS mean_ms,
                    COALESCE(MAX(latency_ms), 0.0) AS max_ms,
                    COALESCE(SUM(CASE WHEN cached THEN 1 ELSE 0 END), 0) AS cache_hit_count,
                    COALESCE(SUM(CASE WHEN rcode = 'SERVFAIL' THEN 1 ELSE 0 END), 0) AS servfail_count
                FROM dns_events
                WHERE ts_ms >= ?
                """,
                [cutoff],
            ).fetchone()
        sample_count = int(row[0]) if row else 0
        cache_hits = int(row[6]) if row else 0
        servfails = int(row[7]) if row else 0
        servfail_rate = servfails / sample_count if sample_count > 0 else 0.0
        return {
            "sample_count": sample_count,
            "p50_ms": round(float(row[1]) if row else 0.0, 3),
            "p95_ms": round(float(row[2]) if row else 0.0, 3),
            "p99_ms": round(float(row[3]) if row else 0.0, 3),
            "mean_ms": round(float(row[4]) if row else 0.0, 3),
            "max_ms": round(float(row[5]) if row else 0.0, 3),
            "cache_hit_count": cache_hits,
            "cache_hit_rate": round(cache_hits / sample_count, 4) if sample_count > 0 else 0.0,
            "servfail_count": servfails,
            "servfail_rate": round(servfail_rate, 4),
            "servfail_spike": servfails >= 3 and servfail_rate >= 0.05,
        }

    def get_domain_profile(self, domain: str) -> dict[str, Any] | None:
        """Fetch full forensic feature breakdown, alerts, and recent events for a domain."""
        norm = domain.strip().lower().rstrip(".")
        with self._lock:
            df = self._conn.execute(
                """
                SELECT
                    domain, apex_domain, subdomain, tld, subdomain_entropy,
                    longest_label_entropy, subdomain_len, label_count, max_label_len,
                    digit_ratio, hex_ratio, vowel_ratio, max_consonant_run,
                    is_punycode, base_encoding_score, tld_risk_weight, nxdomain_z,
                    beacon_score, is_beacon, mean_interval_s, cv, regularity,
                    beacon_samples, tunneling_score, txt_ratio, qpm_z,
                    anomaly_score, is_anomaly, severity, reasons_json, taxonomy,
                    query_count, blocked_count, nxdomain_count,
                    first_seen_ms, last_seen_ms
                FROM domain_features
                WHERE domain = ?
                """,
                [norm],
            ).fetchone()
            if not df:
                return None

            alerts = self._conn.execute(
                """
                SELECT alert_id, ts_ms, client_ip, anomaly_score, severity, reasons_json, alert_type
                FROM anomaly_alerts
                WHERE domain = ?
                ORDER BY ts_ms DESC
                LIMIT 20
                """,
                [norm],
            ).fetchall()

            recent = self._conn.execute(
                """
                SELECT ts_ms, client_ip, qtype, rcode, action, latency_ms, cached
                FROM dns_events
                WHERE domain = ?
                ORDER BY ts_ms DESC
                LIMIT 25
                """,
                [norm],
            ).fetchall()

        return {
            "observed_in_logs": True,
            "domain": df[0],
            "apex_domain": df[1],
            "subdomain": df[2],
            "tld": df[3],
            "features": {
                "subdomain_entropy": round(float(df[4]), 4),
                "longest_label_entropy": round(float(df[5]), 4),
                "subdomain_len": int(df[6]),
                "label_count": int(df[7]),
                "max_label_len": int(df[8]),
                "digit_ratio": round(float(df[9]), 4),
                "hex_ratio": round(float(df[10]), 4),
                "vowel_ratio": round(float(df[11]), 4),
                "max_consonant_run": int(df[12]),
                "is_punycode": bool(df[13]),
                "base_encoding_score": round(float(df[14]), 4),
                "tld_risk_weight": round(float(df[15]), 4),
                "nxdomain_z": round(float(df[16]), 4),
                "txt_ratio": round(float(df[24]), 4),
                "qpm_z": round(float(df[25]), 4),
            },
            "beacon": {
                "beacon_score": round(float(df[17]), 4),
                "is_beacon": bool(df[18]),
                "mean_interval_s": round(float(df[19]), 4),
                "cv": round(float(df[20]), 6),
                "regularity": round(float(df[21]), 4),
                "sample_count": int(df[22]),
            },
            "tunneling_score": round(float(df[23]), 4),
            "anomaly": {
                "anomaly_score": round(float(df[26]), 4),
                "is_anomaly": bool(df[27]),
                "severity": df[28],
                "reasons": json.loads(df[29] or "[]"),
            },
            "taxonomy": df[30],
            "stats": {
                "query_count": int(df[31]),
                "blocked_count": int(df[32]),
                "nxdomain_count": int(df[33]),
                "first_seen_ms": int(df[34]),
                "last_seen_ms": int(df[35]),
            },
            "alerts": [
                {
                    "alert_id": a[0],
                    "ts_ms": int(a[1]),
                    "client_ip": a[2],
                    "anomaly_score": round(float(a[3]), 4),
                    "severity": a[4],
                    "reasons": json.loads(a[5] or "[]"),
                    "alert_type": a[6],
                }
                for a in alerts
            ],
            "recent_queries": [
                {
                    "ts_ms": int(q[0]),
                    "client_ip": q[1],
                    "type": q[2],
                    "rcode": q[3],
                    "action": q[4],
                    "latency_ms": float(q[5]),
                    "cached": bool(q[6]),
                }
                for q in recent
            ],
        }

    def get_summary_metrics(self, hours: int = 24) -> dict[str, Any]:
        """Compute headline telemetry, threat, latency, and ML counters for GET /api/ml/summary."""
        with self._lock:
            ref_ms = self._reference_now_ms()
            cutoff = ref_ms - max(1, hours) * 3_600_000

            ev_row = self._conn.execute(
                """
                SELECT
                    COUNT(*) AS total_queries,
                    COALESCE(SUM(CASE WHEN LOWER(action) LIKE '%block%' OR LOWER(action) LIKE '%deny%' THEN 1 ELSE 0 END), 0) AS blocked_queries,
                    COALESCE(SUM(CASE WHEN rcode = 'NXDOMAIN' THEN 1 ELSE 0 END), 0) AS nxdomain_count,
                    COALESCE(AVG(subdomain_entropy), 0.0) AS mean_entropy,
                    COALESCE(MIN(ts_ms), 0) AS min_ts_ms,
                    COALESCE(MAX(ts_ms), 0) AS max_ts_ms
                FROM dns_events
                WHERE ts_ms >= ?
                """,
                [cutoff],
            ).fetchone()

            alert_row = self._conn.execute(
                """
                SELECT
                    COUNT(*) AS total_alerts,
                    COALESCE(SUM(CASE WHEN severity = 'critical' THEN 1 ELSE 0 END), 0) AS critical_anomalies,
                    COALESCE(SUM(CASE WHEN severity = 'high' THEN 1 ELSE 0 END), 0) AS high_anomalies
                FROM anomaly_alerts
                WHERE ts_ms >= ?
                """,
                [cutoff],
            ).fetchone()

            df_row = self._conn.execute(
                """
                SELECT
                    COUNT(*) AS unique_domains,
                    COALESCE(SUM(CASE WHEN is_anomaly THEN 1 ELSE 0 END), 0) AS anomalous_domains,
                    COALESCE(SUM(CASE WHEN is_beacon THEN 1 ELSE 0 END), 0) AS active_beacon_count,
                    COALESCE(SUM(CASE WHEN tunneling_score >= 0.58 THEN 1 ELSE 0 END), 0) AS tunneling_domains,
                    COALESCE(MAX(nxdomain_z), 0.0) AS max_nxdomain_z,
                    COALESCE(SUM(CASE WHEN first_seen_ms >= ? THEN 1 ELSE 0 END), 0) AS nod_count
                FROM domain_features
                """,
                [cutoff],
            ).fetchone()

            cp_row = self._conn.execute(
                "SELECT COUNT(*) FROM changepoint_events WHERE ts_ms >= ?",
                [cutoff],
            ).fetchone()

        latency = self.get_latency_quantiles(hours=hours)
        total_q = int(ev_row[0]) if ev_row else 0
        min_ts = int(ev_row[4]) if ev_row else 0
        max_ts = int(ev_row[5]) if ev_row else 0
        span_min = max((max_ts - min_ts) / 60_000.0, 1.0) if max_ts > min_ts else 1.0
        nod_count = int(df_row[5]) if df_row else 0

        return {
            "window_hours": hours,
            "total_queries": total_q,
            "blocked_queries": int(ev_row[1]) if ev_row else 0,
            "nxdomain_count": int(ev_row[2]) if ev_row else 0,
            "unique_domains": int(df_row[0]) if df_row else 0,
            "anomaly_count": int(alert_row[0]) if alert_row else 0,
            "anomalous_domains": int(df_row[1]) if df_row else 0,
            "critical_anomalies": int(alert_row[1]) if alert_row else 0,
            "high_anomalies": int(alert_row[2]) if alert_row else 0,
            "mean_entropy": round(float(ev_row[3]) if ev_row else 0.0, 4),
            "max_nxdomain_z": round(float(df_row[4]) if df_row else 0.0, 4),
            "active_beacon_count": int(df_row[2]) if df_row else 0,
            "tunneling_count": int(df_row[3]) if df_row else 0,
            "changepoint_count": int(cp_row[0]) if cp_row else 0,
            "latency_p50_ms": latency["p50_ms"],
            "latency_p95_ms": latency["p95_ms"],
            "latency_p99_ms": latency["p99_ms"],
            "cache_hit_rate": latency["cache_hit_rate"],
            "servfail_rate": latency["servfail_rate"],
            "servfail_spike": latency["servfail_spike"],
            "nod_count": nod_count,
            "nod_rate_per_min": round(nod_count / span_min, 4),
        }

    def get_recent_domain_timestamps(
        self, domain: str, limit: int = 200
    ) -> list[int]:
        """Return ascending timestamps (ms) for a domain from stored history."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT ts_ms
                FROM dns_events
                WHERE domain = ?
                ORDER BY ts_ms DESC
                LIMIT ?
                """,
                [domain, max(1, limit)],
            ).fetchall()
        return sorted(int(r[0]) for r in rows)

    def get_all_seen_domains(self) -> dict[str, int]:
        """Return mapping of domain -> first_seen_ms for NOD tracking."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT domain, first_seen_ms FROM domain_features"
            ).fetchall()
        return {str(r[0]): int(r[1]) for r in rows}

    def get_feature_matrix_rows(self, limit: int = 5000) -> list[list[float]]:
        """Return 9-dimensional ML feature vectors from persisted domain_features."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT subdomain_entropy, max_label_len, digit_ratio, max_consonant_run,
                       nxdomain_z, beacon_score, tunneling_score, txt_ratio, qpm_z
                FROM domain_features
                ORDER BY last_seen_ms DESC
                LIMIT ?
                """,
                [max(1, limit)],
            ).fetchall()
        return [[float(v) for v in r] for r in rows]

    def total_event_count(self) -> int:
        """Return total number of persisted DNS events."""
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) FROM dns_events").fetchone()
        return int(row[0]) if row else 0

    def prune_older_than(self, retention_hours: int = 168) -> dict[str, int]:
        """Delete old rows beyond retention_hours from event/alert/changepoint tables."""
        with self._lock:
            ref_ms = self._reference_now_ms()
            cutoff = ref_ms - max(1, retention_hours) * 3_600_000
            ev_del = self._conn.execute(
                "DELETE FROM dns_events WHERE ts_ms < ?", [cutoff]
            ).fetchone()
            al_del = self._conn.execute(
                "DELETE FROM anomaly_alerts WHERE ts_ms < ?", [cutoff]
            ).fetchone()
            cp_del = self._conn.execute(
                "DELETE FROM changepoint_events WHERE ts_ms < ?", [cutoff]
            ).fetchone()
        return {
            "dns_events_deleted": int(ev_del[0]) if ev_del else 0,
            "anomaly_alerts_deleted": int(al_del[0]) if al_del else 0,
            "changepoint_events_deleted": int(cp_del[0]) if cp_del else 0,
        }
