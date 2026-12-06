"""Real-time analytics processing pipeline tying features, ML models, DuckDB, and SSE."""

from __future__ import annotations

import asyncio
import hashlib
import threading
import time
from collections import defaultdict, deque
from typing import Any

from ublock_analytics.config import AnalyticsConfig
from ublock_analytics.duckdb_store import DuckDBStore
from ublock_analytics.features import (
    BeaconResult,
    DomainLexicalFeatures,
    _zscore_pair,
    classify_domain_taxonomy,
    compute_nxdomain_zscores,
    compute_tunneling_metrics,
    detect_beaconing,
    extract_domain_features,
)
from ublock_analytics.models import (
    ChangePointEvent,
    DomainAnomalyDetector,
    OnlineChangePointEngine,
)
from ublock_analytics.schemas import LogEntry, normalize_log_entry


class AnalyticsPipeline:
    """Thread-safe coordinator for real-time DNS scoring, DuckDB storage, and SSE alerts."""

    def __init__(
        self,
        config: AnalyticsConfig,
        store: DuckDBStore,
        detector: DomainAnomalyDetector | None = None,
        changepoints: OnlineChangePointEngine | None = None,
    ) -> None:
        self.config = config
        self.store = store
        self.detector = detector or DomainAnomalyDetector()
        self.changepoints = changepoints or OnlineChangePointEngine()
        self._lock = threading.RLock()

        self.seen_domains: dict[str, int] = self.store.get_all_seen_domains()
        self.domain_timestamps: dict[str, deque[int]] = {}
        self.recent_events: deque[dict[str, Any]] = deque(maxlen=10_000)

        self._open_bucket_ts: int | None = None
        self._open_bucket_events: list[dict[str, Any]] = []
        self._emitted_preview_cp_ids: set[str] = set()

        self._event_seq = 0
        self._new_domains_since_fit = 0
        self._last_fit_ts = time.monotonic()

        self._loop: asyncio.AbstractEventLoop | None = None
        self._sse_queues: set[asyncio.Queue[dict[str, Any]]] = set()

    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        """Bind running asyncio event loop so thread-safe ingest can push SSE updates."""
        self._loop = loop

    def subscribe_sse(self) -> asyncio.Queue[dict[str, Any]]:
        """Register a subscriber queue for live anomaly/changepoint/summary SSE events."""
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=256)
        with self._lock:
            self._sse_queues.add(q)
        return q

    def unsubscribe_sse(self, q: asyncio.Queue[dict[str, Any]]) -> None:
        """Remove an SSE subscriber queue."""
        with self._lock:
            self._sse_queues.discard(q)

    def broadcast_sse(self, event_name: str, payload: dict[str, Any]) -> None:
        """Dispatch an SSE event to all connected subscriber queues without blocking."""
        with self._lock:
            queues = list(self._sse_queues)
            loop = self._loop
        if not queues:
            return
        msg = {"event": event_name, "data": payload}

        def _put_all() -> None:
            for q in queues:
                if q.full():
                    try:
                        q.get_nowait()
                    except asyncio.QueueEmpty:
                        pass
                try:
                    q.put_nowait(msg)
                except asyncio.QueueFull:
                    pass

        if loop is not None and loop.is_running():
            loop.call_soon_threadsafe(_put_all)
        else:
            _put_all()

    def _get_domain_ts_deque(self, domain: str) -> deque[int]:
        dq = self.domain_timestamps.get(domain)
        if dq is None:
            hist = self.store.get_recent_domain_timestamps(domain, limit=250)
            dq = deque(hist, maxlen=250)
            self.domain_timestamps[domain] = dq
        return dq

    def _make_event_key(self, ev: dict[str, Any]) -> str:
        if ev["id"] > 0:
            return f"go:{ev['id']}"
        self._event_seq += 1
        raw_key = f"{ev['timestamp_ms']}:{ev['client_ip']}:{ev['domain']}:{ev['type']}:{ev['action']}:{self._event_seq}"
        digest = hashlib.blake2b(raw_key.encode("utf-8"), digest_size=12).hexdigest()
        return f"ing:{ev['timestamp_ms']}:{digest}"

    @staticmethod
    def _minute_metrics(events: list[dict[str, Any]]) -> tuple[float, float, float]:
        if not events:
            return 0.0, 0.0, 0.0
        qpm = float(len(events))
        nxd = sum(1 for e in events if e["rcode"] == "NXDOMAIN")
        nxdomain_rate = nxd / qpm
        entropies = [
            extract_domain_features(e["domain"]).subdomain_entropy
            for e in events
            if e["domain"]
        ]
        mean_ent = sum(entropies) / len(entropies) if entropies else 0.0
        return qpm, nxdomain_rate, mean_ent

    def _cp_to_record(self, cp: ChangePointEvent) -> dict[str, Any]:
        return {
            "cp_id": f"{cp.detector}:{cp.metric}:{cp.ts_ms}",
            "ts_ms": cp.ts_ms,
            "metric": cp.metric,
            "detector": cp.detector,
            "baseline_mean": cp.baseline_mean,
            "observed_mean": cp.observed_mean,
            "delta_pct": cp.delta_pct,
            "confidence": cp.confidence,
        }

    def _process_changepoints(
        self, batch_sorted: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        """Update 1-minute bucketed online change-point detectors across batch events."""
        newly_detected: list[dict[str, Any]] = []
        for ev in batch_sorted:
            bucket_ts = (ev["timestamp_ms"] // 60_000) * 60_000
            if self._open_bucket_ts is None:
                self._open_bucket_ts = bucket_ts

            if bucket_ts > self._open_bucket_ts:
                if self._open_bucket_events:
                    qpm, nxd_rate, mean_ent = self._minute_metrics(
                        self._open_bucket_events
                    )
                    committed = self.changepoints.update(
                        ts_ms=self._open_bucket_ts,
                        qpm=qpm,
                        nxdomain_rate=nxd_rate,
                        mean_entropy=mean_ent,
                    )
                    for cp in committed:
                        rec = self._cp_to_record(cp)
                        if rec["cp_id"] not in self._emitted_preview_cp_ids:
                            newly_detected.append(rec)
                self._open_bucket_ts = bucket_ts
                self._open_bucket_events = []
                self._emitted_preview_cp_ids.clear()

            if bucket_ts == self._open_bucket_ts:
                self._open_bucket_events.append(ev)

        # Non-destructively preview the currently open minute so step-change bursts surface immediately
        if self._open_bucket_ts is not None and self._open_bucket_events:
            qpm, nxd_rate, mean_ent = self._minute_metrics(self._open_bucket_events)
            preview_cps = self.changepoints.preview(
                ts_ms=self._open_bucket_ts,
                qpm=qpm,
                nxdomain_rate=nxd_rate,
                mean_entropy=mean_ent,
            )
            for cp in preview_cps:
                rec = self._cp_to_record(cp)
                if rec["cp_id"] not in self._emitted_preview_cp_ids:
                    self._emitted_preview_cp_ids.add(rec["cp_id"])
                    newly_detected.append(rec)

        return newly_detected

    def ingest_batch(
        self, raw_events: list[LogEntry | dict[str, Any]]
    ) -> dict[str, Any]:
        """Score, persist, and evaluate a batch of DNS query log entries synchronously."""
        if not raw_events:
            return {
                "ingested": 0,
                "anomalies_detected": 0,
                "beacons_detected": 0,
                "changepoints_detected": 0,
                "anomalies": [],
                "changepoints": [],
            }

        with self._lock:
            normed = [normalize_log_entry(e) for e in raw_events]
            normed = [e for e in normed if e["domain"]]
            if not normed:
                return {
                    "ingested": 0,
                    "anomalies_detected": 0,
                    "beacons_detected": 0,
                    "changepoints_detected": 0,
                    "anomalies": [],
                    "changepoints": [],
                }

            normed.sort(key=lambda e: e["timestamp_ms"])

            for ev in normed:
                self.recent_events.append(ev)
                dq = self._get_domain_ts_deque(ev["domain"])
                dq.append(ev["timestamp_ms"])
                if ev["domain"] not in self.seen_domains:
                    self.seen_domains[ev["domain"]] = ev["timestamp_ms"]
                    self._new_domains_since_fit += 1

            recent_list = list(self.recent_events)
            window_ms = max(1, self.config.nxdomain_window_s) * 1000
            nxd_stats = compute_nxdomain_zscores(
                recent_list,
                window_s=self.config.nxdomain_window_s,
                baseline_windows=self.config.nxdomain_baseline_windows,
            )
            # Precompute rolling per-bucket NXDOMAIN z-scores so multi-minute batches
            # preserve peak spike scores on the exact window where NXDOMAINs occurred.
            bucket_nx_counts: dict[int, int] = defaultdict(int)
            for ev in recent_list:
                if ev["rcode"] == "NXDOMAIN":
                    bucket_nx_counts[ev["timestamp_ms"] // window_ms] += 1
            min_bucket = min((ev["timestamp_ms"] // window_ms for ev in recent_list), default=0)
            bucket_nxd_z_cache: dict[int, float] = {}

            def _bucket_nxd_z(b_idx: int) -> float:
                if b_idx in bucket_nxd_z_cache:
                    return bucket_nxd_z_cache[b_idx]
                start_b = max(min_bucket, b_idx - self.config.nxdomain_baseline_windows)
                if b_idx <= start_b:
                    z_val = 0.0
                else:
                    base_vals = [float(bucket_nx_counts.get(k, 0)) for k in range(start_b, b_idx)]
                    _, _, _, _, sz, mz = _zscore_pair(
                        float(bucket_nx_counts.get(b_idx, 0)), base_vals, eps=0.5
                    )
                    z_val = max(0.0, sz, mz)
                bucket_nxd_z_cache[b_idx] = z_val
                return z_val

            tunneling_map = compute_tunneling_metrics(recent_list)

            # Per-domain current-minute QPM vs baseline for targeted qpm_z
            max_ts = normed[-1]["timestamp_ms"]
            cur_min_start = max_ts - 60_000
            dom_cur_qpm: dict[str, int] = defaultdict(int)
            for ev in recent_list:
                if ev["timestamp_ms"] >= cur_min_start:
                    dom_cur_qpm[ev["domain"]] += 1

            # Group batch events by domain
            batch_by_domain: dict[str, list[dict[str, Any]]] = defaultdict(list)
            for ev in normed:
                batch_by_domain[ev["domain"]].append(ev)

            domains_order = list(batch_by_domain.keys())
            lexical_map: dict[str, DomainLexicalFeatures] = {}
            beacon_map: dict[str, BeaconResult] = {}
            feature_vectors: list[list[float]] = []
            domain_meta: list[dict[str, Any]] = []

            for dom in domains_order:
                dom_events = batch_by_domain[dom]
                feats = extract_domain_features(dom)
                lexical_map[dom] = feats

                beacon = detect_beaconing(
                    list(self.domain_timestamps[dom]),
                    min_samples=self.config.beacon_min_samples,
                )
                beacon_map[dom] = beacon

                tunn = tunneling_map.get(feats.apex_domain)
                tunnel_score = tunn.tunneling_score if tunn else 0.0
                txt_ratio = (
                    tunn.tunnel_record_ratio
                    if tunn
                    else (
                        sum(1 for e in dom_events if e["type"] in {"TXT", "NULL", "CNAME", "MX"})
                        / len(dom_events)
                    )
                )

                nxd_buckets = [
                    e["timestamp_ms"] // window_ms
                    for e in dom_events
                    if e["rcode"] == "NXDOMAIN"
                ]
                if nxd_buckets:
                    client_zs = [
                        max(
                            nxd_stats.per_client_zscores[e["client_ip"]].z_score,
                            nxd_stats.per_client_zscores[e["client_ip"]].mad_z_score,
                        )
                        for e in dom_events
                        if e["client_ip"] in nxd_stats.per_client_zscores
                    ]
                    win_zs = [_bucket_nxd_z(b) for b in nxd_buckets]
                    nxd_z = max(
                        0.0,
                        nxd_stats.z_score,
                        nxd_stats.mad_z_score,
                        *client_zs,
                        *win_zs,
                    )
                else:
                    nxd_z = 0.0

                cur_qpm = dom_cur_qpm.get(dom, len(dom_events))
                dom_qpm_z = max(0.0, (cur_qpm - 2.0) / 2.5) if cur_qpm > 4 else 0.0

                vec = DomainAnomalyDetector.build_vector(
                    subdomain_entropy=feats.subdomain_entropy,
                    max_label_len=feats.max_label_len,
                    digit_ratio=feats.digit_ratio,
                    consonant_run=feats.max_consonant_run,
                    nxdomain_z=nxd_z,
                    beacon_score=beacon.beacon_score,
                    tunneling_score=tunnel_score,
                    txt_ratio=txt_ratio,
                    qpm_z=dom_qpm_z,
                )
                feature_vectors.append(vec)
                domain_meta.append(
                    {
                        "dom": dom,
                        "events": dom_events,
                        "feats": feats,
                        "beacon": beacon,
                        "tunnel_score": tunnel_score,
                        "txt_ratio": txt_ratio,
                        "nxd_z": nxd_z,
                        "qpm_z": dom_qpm_z,
                    }
                )

            predictions = self.detector.score_batch(feature_vectors)

            domain_records: list[dict[str, Any]] = []
            alerts: list[dict[str, Any]] = []
            domain_pred_map: dict[str, tuple[Any, str]] = {}
            beacons_detected = 0

            for meta, pred in zip(domain_meta, predictions):
                dom = meta["dom"]
                dom_events = meta["events"]
                feats = meta["feats"]
                beacon = meta["beacon"]
                last_ev = dom_events[-1]

                taxonomy = classify_domain_taxonomy(
                    domain=dom,
                    list_id=last_ev["list_id"],
                    action=last_ev["action"],
                    features=feats,
                    beacon_score=beacon.beacon_score,
                    tunneling_score=meta["tunnel_score"],
                    rule=last_ev["rule"],
                )
                domain_pred_map[dom] = (pred, taxonomy)

                if beacon.is_beacon:
                    beacons_detected += 1

                blocked_cnt = sum(
                    1
                    for e in dom_events
                    if "block" in e["action"].lower() or "deny" in e["action"].lower()
                )
                nxd_cnt = sum(1 for e in dom_events if e["rcode"] == "NXDOMAIN")

                domain_records.append(
                    {
                        "domain": dom,
                        "apex_domain": feats.apex_domain,
                        "subdomain": feats.subdomain,
                        "tld": feats.tld,
                        "subdomain_entropy": feats.subdomain_entropy,
                        "longest_label_entropy": feats.longest_label_entropy,
                        "subdomain_len": feats.subdomain_len,
                        "label_count": feats.label_count,
                        "max_label_len": feats.max_label_len,
                        "digit_ratio": feats.digit_ratio,
                        "hex_ratio": feats.hex_ratio,
                        "vowel_ratio": feats.vowel_ratio,
                        "max_consonant_run": feats.max_consonant_run,
                        "is_punycode": feats.is_punycode,
                        "base_encoding_score": feats.base_encoding_score,
                        "tld_risk_weight": feats.tld_risk_weight,
                        "nxdomain_z": meta["nxd_z"],
                        "beacon_score": beacon.beacon_score,
                        "is_beacon": beacon.is_beacon,
                        "mean_interval_s": beacon.mean_interval_s,
                        "cv": beacon.cv,
                        "regularity": beacon.regularity,
                        "beacon_samples": beacon.sample_count,
                        "tunneling_score": meta["tunnel_score"],
                        "txt_ratio": meta["txt_ratio"],
                        "qpm_z": meta["qpm_z"],
                        "anomaly_score": pred.anomaly_score,
                        "is_anomaly": pred.is_anomaly,
                        "severity": pred.severity,
                        "reasons": pred.reasons,
                        "taxonomy": taxonomy,
                        "query_count": len(dom_events),
                        "blocked_count": blocked_cnt,
                        "nxdomain_count": nxd_cnt,
                        "first_seen_ms": dom_events[0]["timestamp_ms"],
                        "last_seen_ms": dom_events[-1]["timestamp_ms"],
                    }
                )

                tunn_suspected = meta["tunnel_score"] >= 0.58
                if pred.is_anomaly or beacon.is_beacon or tunn_suspected:
                    alert_type = "anomaly"
                    if tunn_suspected:
                        alert_type = "tunneling"
                    elif beacon.is_beacon:
                        alert_type = "beacon"
                    elif meta["nxd_z"] >= 3.0:
                        alert_type = "nxdomain_spike"

                    eff_score = pred.anomaly_score
                    if beacon.is_beacon:
                        eff_score = max(eff_score, beacon.beacon_score)
                    if tunn_suspected:
                        eff_score = max(eff_score, meta["tunnel_score"])

                    severity = (
                        "critical"
                        if eff_score >= 0.85
                        else "high"
                        if eff_score >= 0.70
                        else "medium"
                        if eff_score >= 0.50
                        else "low"
                    )
                    alert_id = f"{alert_type}:{dom}:{last_ev['timestamp_ms']}"
                    alerts.append(
                        {
                            "alert_id": alert_id,
                            "ts_ms": last_ev["timestamp_ms"],
                            "domain": dom,
                            "apex_domain": feats.apex_domain,
                            "client_ip": last_ev["client_ip"],
                            "anomaly_score": round(eff_score, 4),
                            "severity": severity,
                            "taxonomy": taxonomy,
                            "reasons": pred.reasons,
                            "alert_type": alert_type,
                        }
                    )

            event_rows: list[dict[str, Any]] = []
            for ev in normed:
                dom = ev["domain"]
                feats = lexical_map[dom]
                pred, taxonomy = domain_pred_map[dom]
                event_rows.append(
                    {
                        "event_key": self._make_event_key(ev),
                        "go_id": ev["id"],
                        "ts_ms": ev["timestamp_ms"],
                        "client_ip": ev["client_ip"],
                        "domain": dom,
                        "apex_domain": feats.apex_domain,
                        "subdomain": feats.subdomain,
                        "tld": feats.tld,
                        "qtype": ev["type"],
                        "rcode": ev["rcode"],
                        "action": ev["action"],
                        "speed": ev["speed"],
                        "latency_ms": ev["latency_ms"],
                        "rule": ev["rule"],
                        "list_id": ev["list_id"],
                        "cached": ev["cached"],
                        "answer_count": ev["answer_count"],
                        "subdomain_entropy": feats.subdomain_entropy,
                        "taxonomy": taxonomy,
                        "anomaly_score": pred.anomaly_score,
                    }
                )

            cp_records = self._process_changepoints(normed)

            self.store.insert_events(event_rows)
            self.store.upsert_domain_features(domain_records)
            if alerts:
                self.store.insert_anomaly_alerts(alerts)
            if cp_records:
                self.store.insert_changepoints(cp_records)

            # Keep in-memory maps bounded during sustained high-cardinality floods
            if len(self.seen_domains) > 55_000 or len(self.domain_timestamps) > 12_000:
                self._prune_memory_locked()

            # Periodic refit check
            now_mono = time.monotonic()
            if (
                self._new_domains_since_fit >= self.config.retrain_new_domains
                and (now_mono - self._last_fit_ts) >= self.config.retrain_interval_s
            ):
                self.retrain_model()

        for alert in alerts:
            self.broadcast_sse("anomaly", alert)
        for cp in cp_records:
            self.broadcast_sse("changepoint", cp)

        return {
            "ingested": len(event_rows),
            "anomalies_detected": len(alerts),
            "beacons_detected": beacons_detected,
            "changepoints_detected": len(cp_records),
            "anomalies": alerts,
            "changepoints": cp_records,
        }

    def retrain_model(self) -> dict[str, Any]:
        """Refit Isolation Forest on persisted feature vectors from DuckDB."""
        rows = self.store.get_feature_matrix_rows(limit=5000)
        refitted = self.detector.fit_from_records(rows)
        with self._lock:
            self._new_domains_since_fit = 0
            self._last_fit_ts = time.monotonic()
        status = self.detector.status()
        status["refitted"] = refitted
        status["source_rows"] = len(rows)
        return status

    def prune_memory(
        self,
        max_seen_domains: int = 50_000,
        max_domain_deques: int = 10_000,
        max_age_hours: int | None = None,
    ) -> dict[str, int]:
        """Bound in-memory seen_domains and per-domain timestamp deques."""
        with self._lock:
            return self._prune_memory_locked(
                max_seen_domains=max_seen_domains,
                max_domain_deques=max_domain_deques,
                max_age_hours=max_age_hours,
            )

    def _prune_memory_locked(
        self,
        max_seen_domains: int = 50_000,
        max_domain_deques: int = 10_000,
        max_age_hours: int | None = None,
    ) -> dict[str, int]:
        removed_deques = 0
        removed_seen = 0
        age_hours = (
            max_age_hours
            if max_age_hours is not None
            else max(self.config.retention_hours, 2)
        )
        age_ms = age_hours * 3_600_000
        ref_ms = max(
            (dq[-1] for dq in self.domain_timestamps.values() if dq), default=0
        )
        if ref_ms == 0 and self.seen_domains:
            ref_ms = max(self.seen_domains.values())

        stale_domains = [
            dom
            for dom, dq in self.domain_timestamps.items()
            if not dq or (ref_ms > 0 and (ref_ms - dq[-1]) > age_ms)
        ]
        for dom in stale_domains:
            del self.domain_timestamps[dom]
            removed_deques += 1

        if len(self.domain_timestamps) > max_domain_deques:
            by_last_seen = sorted(
                self.domain_timestamps.items(),
                key=lambda item: item[1][-1] if item[1] else 0,
            )
            excess = len(self.domain_timestamps) - max_domain_deques
            for dom, _ in by_last_seen[:excess]:
                del self.domain_timestamps[dom]
                removed_deques += 1

        if len(self.seen_domains) > max_seen_domains:
            by_first_seen = sorted(
                self.seen_domains.items(), key=lambda item: item[1]
            )
            excess = len(self.seen_domains) - max_seen_domains
            for dom, _ in by_first_seen[:excess]:
                del self.seen_domains[dom]
                removed_seen += 1

        return {"removed_deques": removed_deques, "removed_seen": removed_seen}

    def analyze_domain(self, domain: str) -> dict[str, Any]:
        """Return stored forensic profile for a domain, or live lexical/ML evaluation if unseen."""
        stored = self.store.get_domain_profile(domain)
        if stored is not None:
            return stored

        feats = extract_domain_features(domain)
        vec = DomainAnomalyDetector.build_vector(
            subdomain_entropy=feats.subdomain_entropy,
            max_label_len=feats.max_label_len,
            digit_ratio=feats.digit_ratio,
            consonant_run=feats.max_consonant_run,
            nxdomain_z=0.0,
            beacon_score=0.0,
            tunneling_score=0.0,
            txt_ratio=0.0,
            qpm_z=0.0,
        )
        pred = self.detector.score_one(vec)
        taxonomy = classify_domain_taxonomy(domain=feats.domain, features=feats)
        return {
            "observed_in_logs": False,
            "domain": feats.domain,
            "apex_domain": feats.apex_domain,
            "subdomain": feats.subdomain,
            "tld": feats.tld,
            "features": {
                "subdomain_entropy": feats.subdomain_entropy,
                "longest_label_entropy": feats.longest_label_entropy,
                "subdomain_len": feats.subdomain_len,
                "label_count": feats.label_count,
                "max_label_len": feats.max_label_len,
                "digit_ratio": feats.digit_ratio,
                "hex_ratio": feats.hex_ratio,
                "vowel_ratio": feats.vowel_ratio,
                "max_consonant_run": feats.max_consonant_run,
                "is_punycode": feats.is_punycode,
                "base_encoding_score": feats.base_encoding_score,
                "tld_risk_weight": feats.tld_risk_weight,
                "nxdomain_z": 0.0,
                "txt_ratio": 0.0,
                "qpm_z": 0.0,
            },
            "beacon": {
                "beacon_score": 0.0,
                "is_beacon": False,
                "mean_interval_s": 0.0,
                "cv": 1.0,
                "regularity": 0.0,
                "sample_count": 0,
            },
            "tunneling_score": 0.0,
            "anomaly": pred.to_dict(),
            "taxonomy": taxonomy,
            "stats": {
                "query_count": 0,
                "blocked_count": 0,
                "nxdomain_count": 0,
                "first_seen_ms": 0,
                "last_seen_ms": 0,
            },
            "alerts": [],
            "recent_queries": [],
        }
