"""Unit tests for statistical DNS feature engineering."""

from __future__ import annotations

import random

from ublock_analytics.features import (
    classify_domain_taxonomy,
    compute_client_profiles,
    compute_latency_stats,
    compute_nod_velocity,
    compute_nxdomain_zscores,
    compute_shannon_entropy,
    compute_tunneling_metrics,
    detect_beaconing,
    extract_domain_features,
    parse_domain,
)


def test_parse_domain_public_suffixes() -> None:
    p1 = parse_domain("api.github.com.")
    assert p1.subdomain == "api"
    assert p1.apex_domain == "github.com"
    assert p1.tld == "com"

    p2 = parse_domain("portal.news.example.co.uk")
    assert p2.subdomain == "portal.news"
    assert p2.apex_domain == "example.co.uk"
    assert p2.tld == "co.uk"

    p3 = parse_domain("edge.cdn.company.com.au")
    assert p3.subdomain == "edge.cdn"
    assert p3.apex_domain == "company.com.au"
    assert p3.tld == "com.au"

    p4 = parse_domain("sub.service.org.uk")
    assert p4.subdomain == "sub"
    assert p4.apex_domain == "service.org.uk"
    assert p4.tld == "org.uk"

    p5 = parse_domain("api.service.co.jp")
    assert p5.subdomain == "api"
    assert p5.apex_domain == "service.co.jp"
    assert p5.tld == "co.jp"

    p6 = parse_domain("assets.app.net.au")
    assert p6.subdomain == "assets"
    assert p6.apex_domain == "app.net.au"
    assert p6.tld == "net.au"


def test_normal_vs_dga_domain_features() -> None:
    assert compute_shannon_entropy("") == 0.0
    assert compute_shannon_entropy("aaaa") == 0.0

    norm1 = extract_domain_features("api.github.com")
    norm2 = extract_domain_features("cdn.cloudflare.com")
    dga1 = extract_domain_features("x9k2m8q4v7p1z3.evil.top")
    dga2 = extract_domain_features("a4f9c2e8b10d7f3e.malware.xyz")
    puny = extract_domain_features("xn--80ak6aa92e.evil.top")

    assert norm1.subdomain_entropy < 2.2
    assert norm2.subdomain_entropy < 2.2
    assert norm1.digit_ratio == 0.0
    assert norm1.tld_risk_weight < 0.2
    assert norm1.base_encoding_score < 0.1

    assert dga1.subdomain_entropy > 3.5
    assert dga2.subdomain_entropy > 3.5
    assert dga1.digit_ratio > 0.35
    assert dga2.hex_ratio == 1.0
    assert dga1.base_encoding_score >= 0.65
    assert dga2.base_encoding_score >= 0.75
    assert dga1.tld_risk_weight >= 0.75
    assert dga2.tld_risk_weight >= 0.75
    assert puny.is_punycode is True


def test_beaconing_detection_periodic_vs_irregular() -> None:
    rng = random.Random(123)
    base_ts = 1_700_000_000_000

    # 30s interval with <2s jitter across 10 samples + sub-250ms duplicate retries
    beacon_ts = []
    for i in range(10):
        jitter_ms = rng.randint(-1200, 1200)
        t = base_ts + i * 30_000 + jitter_ms
        beacon_ts.append(t)
        if i % 3 == 0:
            beacon_ts.append(t + 120)  # sub-250ms retry should collapse

    beacon_res = detect_beaconing(beacon_ts, min_samples=6)
    assert beacon_res.collapsed_retries == 4
    assert beacon_res.sample_count == 10
    assert beacon_res.is_beacon is True
    assert beacon_res.cv < 0.15
    assert beacon_res.regularity >= 0.85
    assert beacon_res.beacon_score >= 0.75
    assert 24.0 <= beacon_res.dominant_period_s <= 36.0

    # Irregular browsing timestamps
    browsing_ts = [base_ts]
    for gap_s in (2, 47, 5, 190, 11, 88, 3, 240, 17):
        browsing_ts.append(browsing_ts[-1] + gap_s * 1000)

    browsing_res = detect_beaconing(browsing_ts, min_samples=6)
    assert browsing_res.is_beacon is False
    assert browsing_res.cv > 0.50


def test_nxdomain_spike_zscore() -> None:
    base_ts = 1_700_000_000_000
    events: list[dict] = []

    # 20 calm baseline minutes (0 or 1 NXDOMAIN per minute, mostly NOERROR)
    for m in range(20):
        win_ts = base_ts + m * 60_000
        for j in range(10):
            events.append(
                {
                    "timestamp_ms": win_ts + j * 4_000,
                    "client_ip": "10.0.0.10" if j % 2 == 0 else "10.0.0.20",
                    "domain": "api.github.com",
                    "rcode": "NXDOMAIN" if (m % 4 == 0 and j == 0) else "NOERROR",
                }
            )

    # Burst of 24 NXDOMAINs in minute 20 from 10.0.0.99
    burst_ts = base_ts + 20 * 60_000
    for k in range(24):
        events.append(
            {
                "timestamp_ms": burst_ts + k * 2_000,
                "client_ip": "10.0.0.99",
                "domain": f"dga{k}x9k2.evil.top",
                "rcode": "NXDOMAIN",
            }
        )

    stats = compute_nxdomain_zscores(events, window_s=60, baseline_windows=60)
    assert stats.current_count == 24
    assert stats.z_score > 3.0
    assert stats.mad_z_score > 3.0
    assert stats.is_spike is True
    assert stats.per_client_zscores["10.0.0.99"].z_score > 3.0
    assert stats.per_client_zscores["10.0.0.99"].is_spike is True


def test_tunneling_detection() -> None:
    base_ts = 1_700_000_000_000
    events: list[dict] = []

    # Tunneling exfiltration over unique long hex subdomains + TXT
    for i in range(15):
        payload = f"{i:04x}a4f9c2e8b10d7f3e9c1b2a4d8e6f"
        events.append(
            {
                "timestamp_ms": base_ts + i * 2_000,
                "client_ip": "10.0.0.50",
                "domain": f"{payload}.exfil.tunnel.xyz",
                "type": "TXT",
                "rcode": "NOERROR",
            }
        )

    # Normal traffic
    for i in range(10):
        events.append(
            {
                "timestamp_ms": base_ts + i * 3_000,
                "client_ip": "10.0.0.10",
                "domain": "api.github.com" if i % 2 == 0 else "cdn.cloudflare.com",
                "type": "A",
                "rcode": "NOERROR",
            }
        )

    tunn = compute_tunneling_metrics(events)
    assert tunn["tunnel.xyz"].is_tunneling_suspected is True
    assert tunn["tunnel.xyz"].tunneling_score >= 0.65
    assert tunn["tunnel.xyz"].unique_subdomain_ratio == 1.0
    assert tunn["tunnel.xyz"].tunnel_record_ratio == 1.0
    assert tunn["github.com"].is_tunneling_suspected is False
    assert tunn["github.com"].tunneling_score < 0.2


def test_nod_latency_clients_and_taxonomy() -> None:
    base_ts = 1_700_000_000_000
    seen = {"api.github.com": base_ts - 60_000}
    events = [
        {
            "timestamp_ms": base_ts + 1000,
            "client_ip": "10.0.0.1",
            "domain": "api.github.com",
            "latency_ms": 1.0,
            "cached": True,
            "rcode": "NOERROR",
            "action": "allow",
        },
        {
            "timestamp_ms": base_ts + 2000,
            "client_ip": "10.0.0.1",
            "domain": "x9k2m8q4v7p1z3.evil.top",
            "latency_ms": 42.0,
            "cached": False,
            "rcode": "SERVFAIL",
            "action": "allow",
        },
        {
            "timestamp_ms": base_ts + 3000,
            "client_ip": "10.0.0.1",
            "domain": "a4f9c2e8b10d7f3e.malware.xyz",
            "latency_ms": 88.0,
            "cached": False,
            "rcode": "SERVFAIL",
            "action": "block",
        },
        {
            "timestamp_ms": base_ts + 4000,
            "client_ip": "10.0.0.1",
            "domain": "new-cdn.cloudflare.com",
            "latency_ms": 12.0,
            "cached": False,
            "rcode": "SERVFAIL",
            "action": "allow",
        },
    ]

    nod = compute_nod_velocity(events, seen)
    assert nod.total_nod_count == 3
    assert nod.high_entropy_nod_count == 2

    lat = compute_latency_stats(events)
    assert lat.sample_count == 4
    assert lat.cache_hit_count == 1
    assert lat.servfail_spike is True
    assert lat.p95_ms >= lat.p50_ms

    profiles = compute_client_profiles(
        events,
        domain_risks={
            "x9k2m8q4v7p1z3.evil.top": 0.9,
            "a4f9c2e8b10d7f3e.malware.xyz": 0.92,
        },
    )
    assert profiles["10.0.0.1"].high_risk_domain_count == 2
    assert profiles["10.0.0.1"].risk_score > 0.3

    assert classify_domain_taxonomy("api.github.com") == "Clean"
    assert classify_domain_taxonomy("x9k2m8q4v7p1z3.evil.top") == "Malware / DGA"
    assert classify_domain_taxonomy("c2.example.com", beacon_score=0.88) == "C2 Beacon"
    assert (
        classify_domain_taxonomy("a1.tunnel.xyz", tunneling_score=0.78)
        == "Tunneling Suspected"
    )
    assert classify_domain_taxonomy("telemetry.example.com") == "Telemetry"
    assert classify_domain_taxonomy("pixel.doubleclick.net") == "Trackers"
    assert classify_domain_taxonomy("ads.example.com", list_id=2, action="block") == "Adware"
    assert classify_domain_taxonomy("www.reddit.com") == "Social"
