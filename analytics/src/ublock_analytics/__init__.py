"""Real-Time DNS Anomaly & Threat Detection Engine for UblockDNS."""

__version__ = "0.2.0"

from ublock_analytics.duckdb_store import DuckDBStore
from ublock_analytics.features import (
    BeaconResult,
    ClientNxdomainStat,
    ClientProfile,
    DomainLexicalFeatures,
    DomainParts,
    LatencyStats,
    NodStats,
    NxdomainStats,
    TunnelingMetrics,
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
from ublock_analytics.models import (
    AnomalyPrediction,
    ChangePointEvent,
    DomainAnomalyDetector,
    OnlineChangePointEngine,
)
from ublock_analytics.pipeline import AnalyticsPipeline
from ublock_analytics.stream_ingestor import StreamIngestor

__all__ = [
    "AnalyticsPipeline",
    "AnomalyPrediction",
    "BeaconResult",
    "ChangePointEvent",
    "ClientNxdomainStat",
    "ClientProfile",
    "DomainAnomalyDetector",
    "DomainLexicalFeatures",
    "DomainParts",
    "DuckDBStore",
    "LatencyStats",
    "NodStats",
    "NxdomainStats",
    "OnlineChangePointEngine",
    "StreamIngestor",
    "TunnelingMetrics",
    "classify_domain_taxonomy",
    "compute_client_profiles",
    "compute_latency_stats",
    "compute_nod_velocity",
    "compute_nxdomain_zscores",
    "compute_shannon_entropy",
    "compute_tunneling_metrics",
    "detect_beaconing",
    "extract_domain_features",
    "parse_domain",
]
