"""Unit tests for Isolation Forest anomaly detector and online change-point detection."""

from __future__ import annotations

import numpy as np

from ublock_analytics.features import extract_domain_features
from ublock_analytics.models import DomainAnomalyDetector, OnlineChangePointEngine


def test_isolation_forest_normal_vs_dga_and_tunneling() -> None:
    detector = DomainAnomalyDetector()

    normal_vecs = []
    for dom in ("api.github.com", "cdn.cloudflare.com", "www.wikipedia.org"):
        f = extract_domain_features(dom)
        normal_vecs.append(
            DomainAnomalyDetector.build_vector(
                subdomain_entropy=f.subdomain_entropy,
                max_label_len=f.max_label_len,
                digit_ratio=f.digit_ratio,
                consonant_run=f.max_consonant_run,
                nxdomain_z=0.1,
                beacon_score=0.1,
                tunneling_score=0.05,
                txt_ratio=0.0,
                qpm_z=0.0,
            )
        )

    dga_f = extract_domain_features("x9k2m8q4v7p1z3.evil.top")
    dga_vec = DomainAnomalyDetector.build_vector(
        subdomain_entropy=dga_f.subdomain_entropy,
        max_label_len=dga_f.max_label_len,
        digit_ratio=dga_f.digit_ratio,
        consonant_run=dga_f.max_consonant_run,
        nxdomain_z=4.2,
        beacon_score=0.1,
        tunneling_score=0.2,
        txt_ratio=0.0,
        qpm_z=1.5,
    )

    tunnel_f = extract_domain_features("a4f9c2e8b10d7f3e9b2c1a0f8e7d.malware.xyz")
    tunnel_vec = DomainAnomalyDetector.build_vector(
        subdomain_entropy=tunnel_f.subdomain_entropy,
        max_label_len=tunnel_f.max_label_len,
        digit_ratio=tunnel_f.digit_ratio,
        consonant_run=tunnel_f.max_consonant_run,
        nxdomain_z=0.5,
        beacon_score=0.15,
        tunneling_score=0.88,
        txt_ratio=0.90,
        qpm_z=3.8,
    )

    normal_preds = detector.score_batch(normal_vecs)
    for pred in normal_preds:
        assert pred.anomaly_score < 0.45
        assert pred.is_anomaly is False

    dga_pred = detector.score_one(dga_vec)
    assert dga_pred.anomaly_score >= 0.70
    assert dga_pred.is_anomaly is True
    assert dga_pred.severity in {"high", "critical"}
    assert any("entropy" in r.lower() for r in dga_pred.reasons)
    assert any("nxdomain" in r.lower() for r in dga_pred.reasons)

    tunnel_pred = detector.score_one(tunnel_vec)
    assert tunnel_pred.anomaly_score >= 0.75
    assert tunnel_pred.is_anomaly is True
    assert tunnel_pred.severity in {"high", "critical"}
    assert any("tunnel" in r.lower() or "txt" in r.lower() for r in tunnel_pred.reasons)


def test_isolation_forest_refit_from_records() -> None:
    detector = DomainAnomalyDetector()
    rng = np.random.default_rng(7)
    healthy = np.column_stack(
        [
            rng.normal(1.6, 0.35, 120),
            rng.normal(8.0, 2.0, 120),
            rng.uniform(0.0, 0.08, 120),
            rng.integers(1, 4, 120),
            rng.normal(0.0, 0.5, 120),
            rng.uniform(0.0, 0.25, 120),
            rng.uniform(0.0, 0.15, 120),
            rng.uniform(0.0, 0.05, 120),
            rng.normal(0.0, 0.5, 120),
        ]
    )
    assert detector.fit_from_records(healthy) is True
    assert detector.is_cold_start is False
    assert detector.trained_samples >= 120

    normal_score = detector.score_one([1.5, 7, 0.0, 2, 0.0, 0.1, 0.05, 0.0, 0.0])
    bad_score = detector.score_one([3.9, 28, 0.45, 9, 5.5, 0.9, 0.85, 0.8, 4.0])
    assert normal_score.anomaly_score < 0.45
    assert bad_score.anomaly_score >= 0.75
    assert bad_score.is_anomaly is True


def test_online_changepoint_page_hinkley_and_bocpd() -> None:
    engine = OnlineChangePointEngine(warmup=6)
    base_ts = 1_700_000_000_000

    # 10 minutes of calm baseline
    calm_events = []
    for i in range(10):
        res = engine.update(
            ts_ms=base_ts + i * 60_000,
            qpm=12.0 + (i % 2) * 0.5,
            nxdomain_rate=0.02 + (i % 3) * 0.005,
            mean_entropy=1.75 + (i % 2) * 0.05,
        )
        calm_events.extend(res)
    assert calm_events == []

    # Step change across all 3 metrics for 4 minutes
    detected = []
    for j in range(10, 14):
        res = engine.update(
            ts_ms=base_ts + j * 60_000,
            qpm=85.0,
            nxdomain_rate=0.65,
            mean_entropy=3.65,
        )
        detected.extend(res)

    pairs = {(ev.metric, ev.detector) for ev in detected}
    assert ("qpm", "page_hinkley") in pairs
    assert ("qpm", "bocpd") in pairs
    assert ("nxdomain_rate", "page_hinkley") in pairs
    assert ("nxdomain_rate", "bocpd") in pairs
    assert ("mean_entropy", "page_hinkley") in pairs
    assert ("mean_entropy", "bocpd") in pairs
    for ev in detected:
        assert ev.observed_mean > ev.baseline_mean
        assert ev.delta_pct > 50.0
        assert ev.confidence >= 0.65
