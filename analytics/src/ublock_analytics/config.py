"""Configuration loaded from environment variables for ublock-analytics."""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class AnalyticsConfig:
    """Runtime settings for the DNS anomaly & threat detection service."""

    go_api_url: str
    stream_token: str
    sqlite_path: str
    duckdb_path: str
    host: str
    port: int
    retention_hours: int
    retrain_interval_s: int
    retrain_new_domains: int
    summary_tick_s: float
    disable_ingestor: bool
    nxdomain_window_s: int
    nxdomain_baseline_windows: int
    beacon_min_samples: int

    @classmethod
    def from_env(cls) -> AnalyticsConfig:
        """Build configuration from process environment variables."""
        return cls(
            go_api_url=os.getenv("GO_API_URL", "http://127.0.0.1:8080").rstrip("/"),
            stream_token=os.getenv("UBLOCKDNS_STREAM_TOKEN", "").strip(),
            sqlite_path=os.getenv("UBLOCKDNS_SQLITE_PATH", "").strip(),
            duckdb_path=os.getenv("UBLOCKDNS_DUCKDB_PATH", "./data/analytics.duckdb"),
            host=os.getenv("ANALYTICS_HOST", "127.0.0.1"),
            port=int(os.getenv("ANALYTICS_PORT", "8090")),
            retention_hours=int(os.getenv("ANALYTICS_RETENTION_HOURS", "168")),
            retrain_interval_s=int(os.getenv("ANALYTICS_RETRAIN_INTERVAL_S", "300")),
            retrain_new_domains=int(os.getenv("ANALYTICS_RETRAIN_NEW_DOMAINS", "250")),
            summary_tick_s=float(os.getenv("ANALYTICS_SUMMARY_TICK_S", "5.0")),
            disable_ingestor=os.getenv("UBLOCKDNS_DISABLE_INGESTOR", "").lower()
            in {"1", "true", "yes"},
            nxdomain_window_s=int(os.getenv("ANALYTICS_NXDOMAIN_WINDOW_S", "60")),
            nxdomain_baseline_windows=int(
                os.getenv("ANALYTICS_NXDOMAIN_BASELINE_WINDOWS", "60")
            ),
            beacon_min_samples=int(os.getenv("ANALYTICS_BEACON_MIN_SAMPLES", "6")),
        )
