"""Statistical DNS lexical, temporal, tunneling, and client feature engineering."""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from typing import Any

import numpy as np

from ublock_analytics.schemas import normalize_log_entry

# Common multi-label public suffixes (e.g. .co.uk, .com.au)
MULTI_LABEL_PUBLIC_SUFFIXES: frozenset[str] = frozenset(
    {
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "me.uk",
        "net.uk",
        "ltd.uk",
        "plc.uk",
        "com.au",
        "net.au",
        "org.au",
        "edu.au",
        "gov.au",
        "asn.au",
        "id.au",
        "co.jp",
        "or.jp",
        "ne.jp",
        "ac.jp",
        "go.jp",
        "ed.jp",
        "co.nz",
        "net.nz",
        "org.nz",
        "govt.nz",
        "com.br",
        "net.br",
        "org.br",
        "com.cn",
        "net.cn",
        "org.cn",
        "edu.cn",
        "gov.cn",
        "co.in",
        "net.in",
        "org.in",
        "ac.in",
        "gov.in",
        "co.kr",
        "or.kr",
        "ne.kr",
        "com.sg",
        "com.tw",
        "com.hk",
        "co.za",
        "com.mx",
        "com.tr",
        "com.ar",
        "co.il",
        "com.ua",
        "co.id",
        "com.my",
        "com.ph",
        "com.vn",
        "co.th",
        "com.pl",
        "com.es",
    }
)

TLD_RISK_WEIGHTS: dict[str, float] = {
    # High-abuse / disposable TLDs
    "top": 0.85,
    "xyz": 0.80,
    "tk": 0.90,
    "ml": 0.90,
    "ga": 0.90,
    "cf": 0.90,
    "gq": 0.90,
    "pw": 0.85,
    "click": 0.85,
    "buzz": 0.82,
    "icu": 0.82,
    "cam": 0.80,
    "rest": 0.80,
    "cfd": 0.80,
    "sbs": 0.80,
    "zip": 0.85,
    "mov": 0.80,
    "su": 0.80,
    "work": 0.75,
    "bid": 0.78,
    "loan": 0.82,
    "win": 0.78,
    "quest": 0.78,
    "cyou": 0.82,
    "club": 0.68,
    "vip": 0.72,
    "cc": 0.65,
    "ru": 0.65,
    "cn": 0.62,
    # Moderate risk / commercial
    "info": 0.45,
    "biz": 0.48,
    "online": 0.50,
    "site": 0.50,
    "store": 0.45,
    "space": 0.48,
    "live": 0.42,
    "tech": 0.35,
    "shop": 0.42,
    "pro": 0.35,
    "ws": 0.52,
    "tv": 0.28,
    "me": 0.25,
    "io": 0.22,
    "ai": 0.20,
    "in": 0.30,
    # Low-risk / mainstream / local
    "com": 0.10,
    "org": 0.10,
    "net": 0.12,
    "edu": 0.05,
    "gov": 0.05,
    "mil": 0.05,
    "co.uk": 0.10,
    "org.uk": 0.10,
    "com.au": 0.10,
    "net.au": 0.12,
    "co.jp": 0.10,
    "de": 0.12,
    "fr": 0.12,
    "ca": 0.10,
    "nl": 0.12,
    "ch": 0.10,
    "local": 0.05,
    "lan": 0.05,
    "home": 0.05,
    "internal": 0.05,
    "arpa": 0.05,
}

_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_VOWELS = frozenset("aeiou")
_CONSONANTS = frozenset("bcdfghjklmnpqrstvwxyz")
_HEX_CHARS = frozenset("0123456789abcdef")
_BASE32_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz234567=")
_TUNNEL_RECORD_TYPES = frozenset({"TXT", "NULL", "CNAME", "MX", "SRV", "ANY"})

_MALWARE_RULE_KEYWORDS = ("malware", "dga", "ransom", "botnet", "c2", "phish", "tif", "threat")
_TELEMETRY_KEYWORDS = (
    "telemetry",
    "metrics",
    "sentry",
    "crashlytics",
    "diag",
    "vortex.data.microsoft",
    "app-measurement",
    "logs.",
    "events.",
    "stats.",
    "collector",
)
_TRACKER_KEYWORDS = (
    "track",
    "tracker",
    "analytics",
    "pixel",
    "doubleclick",
    "segment",
    "mixpanel",
    "amplitude",
    "hotjar",
    "clarity.ms",
    "criteo",
    "taboola",
    "outbrain",
    "scorecardresearch",
    "chartbeat",
    "demdex",
    "omtrdc",
    "quantserve",
)
_ADWARE_KEYWORDS = (
    "ads.",
    "adservice",
    "adsystem",
    "adnxs",
    "pubmatic",
    "rubiconproject",
    "openx",
    "adsrvr",
    "admob",
    "adcolony",
    "applovin",
    "mopub",
    "popads",
    "adserver",
    "pagead",
)
_SOCIAL_APEX = frozenset(
    {
        "facebook.com",
        "fbcdn.net",
        "instagram.com",
        "tiktok.com",
        "twitter.com",
        "x.com",
        "reddit.com",
        "redd.it",
        "snapchat.com",
        "linkedin.com",
        "pinterest.com",
        "discord.com",
        "discordapp.com",
        "whatsapp.net",
        "whatsapp.com",
        "threads.net",
    }
)


@dataclass(slots=True)
class DomainParts:
    """Decomposed DNS domain name components."""

    raw: str
    subdomain: str
    apex_domain: str
    tld: str
    labels: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class DomainLexicalFeatures:
    """Lexical and statistical features extracted from a domain name."""

    domain: str
    subdomain: str
    apex_domain: str
    tld: str
    subdomain_entropy: float
    longest_label_entropy: float
    subdomain_len: int
    label_count: int
    max_label_len: int
    digit_ratio: float
    hex_ratio: float
    vowel_ratio: float
    max_consonant_run: int
    is_punycode: bool
    base_encoding_score: float
    tld_risk_weight: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ClientNxdomainStat:
    """Per-client NXDOMAIN spike statistics."""

    client_ip: str
    current_count: int
    current_total: int
    current_rate: float
    baseline_mean: float
    baseline_std: float
    z_score: float
    mad_z_score: float
    is_spike: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class NxdomainStats:
    """Global and per-client rolling-window NXDOMAIN spike statistics."""

    window_s: int
    baseline_windows: int
    current_count: int
    current_total: int
    current_rate: float
    baseline_mean: float
    baseline_std: float
    baseline_median: float
    baseline_mad: float
    z_score: float
    mad_z_score: float
    rate_z_score: float
    is_spike: bool
    per_client_zscores: dict[str, ClientNxdomainStat] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["per_client_zscores"] = {
            k: v.to_dict() for k, v in self.per_client_zscores.items()
        }
        return data


@dataclass(slots=True)
class BeaconResult:
    """Temporal periodicity & C2 beaconing evaluation result."""

    is_beacon: bool
    sample_count: int
    collapsed_retries: int
    mean_interval_s: float
    std_interval_s: float
    cv: float
    regularity: float
    dominant_period_s: float
    periodicity_confidence: float
    beacon_score: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class TunnelingMetrics:
    """Per-apex-domain DNS tunneling indicators."""

    apex_domain: str
    total_queries: int
    unique_subdomains: int
    unique_subdomain_ratio: float
    total_subdomain_bytes: int
    bytes_per_min: float
    tunnel_record_ratio: float
    mean_subdomain_len: float
    mean_subdomain_entropy: float
    tunneling_score: float
    is_tunneling_suspected: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class NodStats:
    """Newly Observed Domain (NOD) velocity metrics."""

    total_nod_count: int
    high_entropy_nod_count: int
    nod_rate_per_min: float
    high_entropy_nod_rate_per_min: float
    nod_domains: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class LatencyStats:
    """Latency percentiles, cache efficiency, and SERVFAIL spike metrics."""

    sample_count: int
    p50_ms: float
    p95_ms: float
    p99_ms: float
    mean_ms: float
    max_ms: float
    cache_hit_count: int
    cache_hit_rate: float
    servfail_count: int
    servfail_rate: float
    servfail_spike: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ClientProfile:
    """Per-client DNS behavior and risk profile."""

    client_ip: str
    query_count: int
    blocked_count: int
    block_rate: float
    nxdomain_count: int
    nxdomain_ratio: float
    mean_entropy: float
    active_beacon_count: int
    high_risk_domain_count: int
    max_domain_risk: float
    risk_score: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def parse_domain(domain: str) -> DomainParts:
    """Split a domain into subdomain, apex_domain, and tld with public-suffix awareness."""
    clean = (domain or "").strip().lower().rstrip(".")
    if not clean:
        return DomainParts(raw="", subdomain="", apex_domain="", tld="", labels=[])

    if _IPV4_RE.match(clean) or ":" in clean:
        return DomainParts(
            raw=clean, subdomain="", apex_domain=clean, tld="", labels=[clean]
        )

    labels = [lbl for lbl in clean.split(".") if lbl]
    if not labels:
        return DomainParts(raw=clean, subdomain="", apex_domain=clean, tld="", labels=[])

    if len(labels) == 1:
        return DomainParts(
            raw=clean, subdomain="", apex_domain=labels[0], tld="", labels=labels
        )

    two_label_suffix = f"{labels[-2]}.{labels[-1]}"
    if two_label_suffix in MULTI_LABEL_PUBLIC_SUFFIXES:
        tld = two_label_suffix
        if len(labels) >= 3:
            apex_domain = ".".join(labels[-3:])
            subdomain = ".".join(labels[:-3])
        else:
            apex_domain = clean
            subdomain = ""
        return DomainParts(
            raw=clean,
            subdomain=subdomain,
            apex_domain=apex_domain,
            tld=tld,
            labels=labels,
        )

    tld = labels[-1]
    apex_domain = ".".join(labels[-2:])
    subdomain = ".".join(labels[:-2])
    return DomainParts(
        raw=clean,
        subdomain=subdomain,
        apex_domain=apex_domain,
        tld=tld,
        labels=labels,
    )


def compute_shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text or len(text) <= 1:
        return 0.0
    length = len(text)
    counts = Counter(text)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return float(entropy)


def _max_consonant_run(text: str) -> int:
    best = 0
    cur = 0
    for ch in text.lower():
        if ch in _CONSONANTS:
            cur += 1
            if cur > best:
                best = cur
        else:
            cur = 0
    return best


def _compute_base_encoding_score(
    raw_domain: str,
    target_text: str,
    longest_label: str,
    longest_entropy: float,
    digit_ratio: float,
    hex_ratio: float,
) -> float:
    """Estimate likelihood [0, 1] that host labels contain hex/base32/base64-encoded payloads."""
    if not target_text:
        return 0.0

    score = 0.0
    clean_longest = longest_label.replace("-", "").replace("_", "")

    # Hex / Base16 check
    if len(clean_longest) >= 8 and hex_ratio >= 0.92 and digit_ratio >= 0.12:
        score = max(score, 0.70 + 0.25 * min(1.0, (len(clean_longest) - 8) / 16.0))

    # Base32 check (A-Z, 2-7, high entropy, longer label)
    if (
        len(clean_longest) >= 12
        and all(ch in _BASE32_CHARS for ch in clean_longest)
        and longest_entropy >= 2.9
        and digit_ratio >= 0.08
    ):
        score = max(score, 0.65 + 0.25 * min(1.0, (len(clean_longest) - 12) / 20.0))

    # High-entropy mixed alphanumeric payload (Base64url / DGA)
    if len(clean_longest) >= 12 and longest_entropy >= 3.3 and digit_ratio >= 0.15:
        ent_factor = min(1.0, (longest_entropy - 3.0) / 1.2)
        len_factor = min(1.0, (len(clean_longest) - 10) / 20.0)
        score = max(score, 0.45 + 0.35 * ent_factor + 0.15 * len_factor)

    # Raw mixed-case signal in subdomain/label (strong base64 tunneling indicator)
    has_upper = any("A" <= c <= "Z" for c in raw_domain)
    has_lower = any("a" <= c <= "z" for c in raw_domain)
    if has_upper and has_lower and len(clean_longest) >= 12 and longest_entropy >= 3.2:
        score = max(score, 0.80)

    return float(min(1.0, max(0.0, score)))


def extract_domain_features(domain: str) -> DomainLexicalFeatures:
    """Extract lexical & entropy threat features from a DNS domain string."""
    raw_trimmed = (domain or "").strip().rstrip(".")
    parts = parse_domain(raw_trimmed)
    labels = parts.labels

    tld_parts_count = len(parts.tld.split(".")) if parts.tld else 0
    non_tld_labels = (
        labels[: len(labels) - tld_parts_count] if tld_parts_count > 0 else labels
    )
    if not non_tld_labels:
        non_tld_labels = labels

    sub_no_dots = parts.subdomain.replace(".", "")
    subdomain_entropy = compute_shannon_entropy(sub_no_dots) if sub_no_dots else 0.0

    longest_label = max(non_tld_labels, key=len) if non_tld_labels else ""
    longest_label_entropy = compute_shannon_entropy(longest_label)

    subdomain_len = len(parts.subdomain)
    label_count = len(labels)
    max_label_len = max((len(lbl) for lbl in labels), default=0)

    # Focus lexical ratios on subdomain when present, otherwise SLD host label
    lexical_target = sub_no_dots if sub_no_dots else (non_tld_labels[0] if non_tld_labels else "")
    lexical_alnum = [ch for ch in lexical_target if ch.isalnum()]
    denom = max(len(lexical_alnum), 1)

    digit_ratio = sum(1 for ch in lexical_alnum if ch.isdigit()) / denom if lexical_alnum else 0.0
    hex_ratio = sum(1 for ch in lexical_alnum if ch in _HEX_CHARS) / denom if lexical_alnum else 0.0
    alpha_chars = [ch for ch in lexical_alnum if ch.isalpha()]
    vowel_ratio = (
        sum(1 for ch in alpha_chars if ch in _VOWELS) / len(lexical_alnum)
        if lexical_alnum
        else 0.0
    )

    max_consonant_run = max((_max_consonant_run(lbl) for lbl in non_tld_labels), default=0)
    is_punycode = any(lbl.startswith("xn--") for lbl in labels)
    base_encoding_score = _compute_base_encoding_score(
        raw_domain=raw_trimmed,
        target_text=lexical_target,
        longest_label=longest_label,
        longest_entropy=longest_label_entropy,
        digit_ratio=digit_ratio,
        hex_ratio=hex_ratio,
    )
    tld_risk_weight = TLD_RISK_WEIGHTS.get(parts.tld, 0.30 if parts.tld else 0.05)

    return DomainLexicalFeatures(
        domain=parts.raw,
        subdomain=parts.subdomain,
        apex_domain=parts.apex_domain,
        tld=parts.tld,
        subdomain_entropy=round(subdomain_entropy, 6),
        longest_label_entropy=round(longest_label_entropy, 6),
        subdomain_len=subdomain_len,
        label_count=label_count,
        max_label_len=max_label_len,
        digit_ratio=round(digit_ratio, 6),
        hex_ratio=round(hex_ratio, 6),
        vowel_ratio=round(vowel_ratio, 6),
        max_consonant_run=max_consonant_run,
        is_punycode=is_punycode,
        base_encoding_score=round(base_encoding_score, 6),
        tld_risk_weight=round(tld_risk_weight, 6),
    )


def _zscore_pair(
    current: float, baseline_values: list[float], eps: float = 0.5
) -> tuple[float, float, float, float, float, float]:
    """Compute (mu, sigma, median, mad, std_z, mad_z) robustly."""
    if not baseline_values:
        return 0.0, 0.0, 0.0, 0.0, 0.0, 0.0
    arr = np.asarray(baseline_values, dtype=np.float64)
    mu = float(np.mean(arr))
    sigma = float(np.std(arr))
    median = float(np.median(arr))
    mad = float(np.median(np.abs(arr - median)))
    std_z = (current - mu) / max(sigma, eps)
    mad_z = 0.6745 * (current - median) / max(mad, eps)
    return mu, sigma, median, mad, float(std_z), float(mad_z)


def compute_nxdomain_zscores(
    events: list[dict[str, Any]],
    window_s: int = 60,
    baseline_windows: int = 60,
) -> NxdomainStats:
    """Compute rolling-window NXDOMAIN counts, rates, standard z-scores, and MAD z-scores."""
    if not events:
        return NxdomainStats(
            window_s=window_s,
            baseline_windows=baseline_windows,
            current_count=0,
            current_total=0,
            current_rate=0.0,
            baseline_mean=0.0,
            baseline_std=0.0,
            baseline_median=0.0,
            baseline_mad=0.0,
            z_score=0.0,
            mad_z_score=0.0,
            rate_z_score=0.0,
            is_spike=False,
            per_client_zscores={},
        )

    normed = [normalize_log_entry(e) for e in events]
    window_ms = max(1, int(window_s)) * 1000
    max_ts = max(e["timestamp_ms"] for e in normed)
    min_ts = min(e["timestamp_ms"] for e in normed)

    total_span_buckets = max(1, int((max_ts - min_ts) // window_ms) + 1)
    max_bucket_idx = min(baseline_windows, total_span_buckets - 1)

    global_nx: dict[int, int] = defaultdict(int)
    global_tot: dict[int, int] = defaultdict(int)
    client_nx: dict[str, dict[int, int]] = defaultdict(lambda: defaultdict(int))
    client_tot: dict[str, dict[int, int]] = defaultdict(lambda: defaultdict(int))

    for ev in normed:
        bucket_idx = int((max_ts - ev["timestamp_ms"]) // window_ms)
        if bucket_idx < 0 or bucket_idx > max_bucket_idx:
            continue
        is_nx = ev["rcode"] == "NXDOMAIN"
        global_tot[bucket_idx] += 1
        client_tot[ev["client_ip"]][bucket_idx] += 1
        if is_nx:
            global_nx[bucket_idx] += 1
            client_nx[ev["client_ip"]][bucket_idx] += 1

    current_count = global_nx.get(0, 0)
    current_total = global_tot.get(0, 0)
    current_rate = current_count / max(current_total, 1)

    baseline_counts = [float(global_nx.get(b, 0)) for b in range(1, max_bucket_idx + 1)]
    baseline_rates = [
        global_nx.get(b, 0) / max(global_tot.get(b, 0), 1)
        for b in range(1, max_bucket_idx + 1)
    ]

    mu, sigma, median, mad, z_score, mad_z_score = _zscore_pair(
        float(current_count), baseline_counts, eps=0.5
    )
    _, _, _, _, rate_z_score, _ = _zscore_pair(
        float(current_rate), baseline_rates, eps=0.05
    )

    per_client: dict[str, ClientNxdomainStat] = {}
    for cip, tot_map in client_tot.items():
        c_cur_nx = client_nx[cip].get(0, 0)
        c_cur_tot = tot_map.get(0, 0)
        c_cur_rate = c_cur_nx / max(c_cur_tot, 1)
        c_base_counts = [
            float(client_nx[cip].get(b, 0)) for b in range(1, max_bucket_idx + 1)
        ]
        c_mu, c_sigma, _, _, c_z, c_mad_z = _zscore_pair(
            float(c_cur_nx), c_base_counts, eps=0.5
        )
        per_client[cip] = ClientNxdomainStat(
            client_ip=cip,
            current_count=c_cur_nx,
            current_total=c_cur_tot,
            current_rate=round(c_cur_rate, 6),
            baseline_mean=round(c_mu, 6),
            baseline_std=round(c_sigma, 6),
            z_score=round(c_z, 4),
            mad_z_score=round(c_mad_z, 4),
            is_spike=(c_z > 3.0 or c_mad_z > 3.0) and c_cur_nx >= 3,
        )

    is_spike = (z_score > 3.0 or mad_z_score > 3.0) and current_count >= 3

    return NxdomainStats(
        window_s=window_s,
        baseline_windows=baseline_windows,
        current_count=current_count,
        current_total=current_total,
        current_rate=round(current_rate, 6),
        baseline_mean=round(mu, 6),
        baseline_std=round(sigma, 6),
        baseline_median=round(median, 6),
        baseline_mad=round(mad, 6),
        z_score=round(z_score, 4),
        mad_z_score=round(mad_z_score, 4),
        rate_z_score=round(rate_z_score, 4),
        is_spike=is_spike,
        per_client_zscores=per_client,
    )


def _compute_periodicity_fft_autocorr(
    kept_ts_ms: list[int], mean_interval_s: float
) -> tuple[float, float]:
    """Compute dominant period (s) and periodicity confidence [0, 1] using FFT + autocorrelation."""
    if len(kept_ts_ms) < 4 or mean_interval_s <= 0:
        return 0.0, 0.0

    span_s = (kept_ts_ms[-1] - kept_ts_ms[0]) / 1000.0
    if span_s <= 0:
        return 0.0, 0.0

    # Choose uniform grid resolution (~10 bins per mean interval, capped for O(N log N) speed)
    bin_s = max(0.25, min(2.0, mean_interval_s / 10.0))
    n_bins = int(math.ceil(span_s / bin_s)) + 1
    if n_bins > 2048:
        bin_s = span_s / 2048.0
        n_bins = 2049

    if n_bins < 8:
        return mean_interval_s, 0.0

    grid = np.zeros(n_bins, dtype=np.float64)
    rel_s = (np.asarray(kept_ts_ms, dtype=np.float64) - kept_ts_ms[0]) / 1000.0
    # Deposit small Gaussian pulse per event so sub-2s jitter aligns cleanly in phase
    pulse_sigma_bins = max(0.75, (0.08 * mean_interval_s) / bin_s)
    radius = int(math.ceil(3.0 * pulse_sigma_bins))
    for t in rel_s:
        center = int(round(t / bin_s))
        lo = max(0, center - radius)
        hi = min(n_bins, center + radius + 1)
        idx = np.arange(lo, hi, dtype=np.float64)
        grid[lo:hi] += np.exp(-0.5 * ((idx - t / bin_s) / pulse_sigma_bins) ** 2)

    centered = grid - float(np.mean(grid))
    energy = float(np.sum(centered**2))
    if energy <= 1e-12:
        return mean_interval_s, 0.0

    # FFT spectral dominance
    fft_mag = np.abs(np.fft.rfft(centered))
    freqs = np.fft.rfftfreq(n_bins, d=bin_s)
    if len(fft_mag) <= 2:
        return mean_interval_s, 0.0

    ac_power = fft_mag[1:] ** 2
    ac_freqs = freqs[1:]
    peak_idx = int(np.argmax(ac_power))
    dom_freq = float(ac_freqs[peak_idx])
    dominant_period_s = (1.0 / dom_freq) if dom_freq > 0 else mean_interval_s

    total_ac_power = float(np.sum(ac_power))
    # Include fundamental + 2nd harmonic bin neighborhoods around peak
    band_low = max(0, peak_idx - 1)
    band_high = min(len(ac_power), peak_idx + 2)
    spectral_concentration = float(np.sum(ac_power[band_low:band_high])) / max(
        total_ac_power, 1e-12
    )

    # Normalized autocorrelation at lag corresponding to mean_interval_s (+/- 1 bin)
    autocorr = np.correlate(centered, centered, mode="full")[n_bins - 1 :] / energy
    target_lag = int(round(mean_interval_s / bin_s))
    lag_lo = max(1, target_lag - max(1, int(round(0.15 * target_lag))))
    lag_hi = min(len(autocorr), target_lag + max(1, int(round(0.15 * target_lag))) + 1)
    lag_autocorr = float(np.max(autocorr[lag_lo:lag_hi])) if lag_lo < lag_hi else 0.0
    lag_autocorr = max(0.0, min(1.0, lag_autocorr))

    confidence = min(1.0, max(0.0, 0.45 * spectral_concentration * 2.2 + 0.55 * lag_autocorr))
    return float(dominant_period_s), float(confidence)


def detect_beaconing(timestamps_ms: list[int], min_samples: int = 6) -> BeaconResult:
    """Detect periodic C2 beaconing from event timestamps after collapsing sub-250ms retries."""
    if not timestamps_ms:
        return BeaconResult(
            is_beacon=False,
            sample_count=0,
            collapsed_retries=0,
            mean_interval_s=0.0,
            std_interval_s=0.0,
            cv=1.0,
            regularity=0.0,
            dominant_period_s=0.0,
            periodicity_confidence=0.0,
            beacon_score=0.0,
        )

    ts_sorted = sorted(int(t) for t in timestamps_ms)
    kept: list[int] = [ts_sorted[0]]
    collapsed_retries = 0
    for ts in ts_sorted[1:]:
        if ts - kept[-1] >= 250:
            kept.append(ts)
        else:
            collapsed_retries += 1

    sample_count = len(kept)
    if sample_count < min_samples:
        return BeaconResult(
            is_beacon=False,
            sample_count=sample_count,
            collapsed_retries=collapsed_retries,
            mean_interval_s=0.0,
            std_interval_s=0.0,
            cv=1.0,
            regularity=0.0,
            dominant_period_s=0.0,
            periodicity_confidence=0.0,
            beacon_score=0.0,
        )

    dt = np.diff(np.asarray(kept, dtype=np.float64)) / 1000.0
    dt = dt[dt > 0]
    if len(dt) == 0:
        return BeaconResult(
            is_beacon=False,
            sample_count=sample_count,
            collapsed_retries=collapsed_retries,
            mean_interval_s=0.0,
            std_interval_s=0.0,
            cv=1.0,
            regularity=0.0,
            dominant_period_s=0.0,
            periodicity_confidence=0.0,
            beacon_score=0.0,
        )

    mean_interval_s = float(np.mean(dt))
    std_interval_s = float(np.std(dt, ddof=1)) if len(dt) > 1 else 0.0
    cv = (std_interval_s / mean_interval_s) if mean_interval_s > 0 else 1.0
    regularity = max(0.0, 1.0 - min(cv, 1.0))

    dominant_period_s, periodicity_confidence = _compute_periodicity_fft_autocorr(
        kept, mean_interval_s
    )

    sample_support = min(1.0, sample_count / max(min_samples, 10))
    beacon_score = min(
        1.0,
        max(
            0.0,
            regularity * (0.55 + 0.30 * periodicity_confidence + 0.15 * sample_support),
        ),
    )

    is_beacon = cv < 0.25 and regularity >= 0.72 and sample_count >= min_samples

    return BeaconResult(
        is_beacon=is_beacon,
        sample_count=sample_count,
        collapsed_retries=collapsed_retries,
        mean_interval_s=round(mean_interval_s, 4),
        std_interval_s=round(std_interval_s, 4),
        cv=round(cv, 6),
        regularity=round(regularity, 6),
        dominant_period_s=round(dominant_period_s, 4),
        periodicity_confidence=round(periodicity_confidence, 6),
        beacon_score=round(beacon_score, 6),
    )


def compute_tunneling_metrics(events: list[dict[str, Any]]) -> dict[str, TunnelingMetrics]:
    """Compute per-apex-domain DNS tunneling indicators sorted by tunneling_score descending."""
    if not events:
        return {}

    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for raw in events:
        ev = normalize_log_entry(raw)
        if not ev["domain"]:
            continue
        parts = parse_domain(ev["domain"])
        if not parts.apex_domain:
            continue
        grouped[parts.apex_domain].append((ev, parts))

    results: list[TunnelingMetrics] = []
    for apex, items in grouped.items():
        total = len(items)
        unique_subs = {p.subdomain for _, p in items if p.subdomain}
        unique_ratio = len(unique_subs) / total

        sub_lens = [len(p.subdomain) for _, p in items]
        sub_bytes = sum(sub_lens)
        sub_entropies = [
            compute_shannon_entropy(p.subdomain.replace(".", ""))
            for _, p in items
            if p.subdomain
        ]
        mean_sub_len = float(np.mean(sub_lens)) if sub_lens else 0.0
        mean_sub_entropy = float(np.mean(sub_entropies)) if sub_entropies else 0.0

        timestamps = [ev["timestamp_ms"] for ev, _ in items]
        span_min = max((max(timestamps) - min(timestamps)) / 60_000.0, 1.0)
        bytes_per_min = sub_bytes / span_min

        tunnel_records = sum(
            1 for ev, _ in items if ev["type"] in _TUNNEL_RECORD_TYPES
        )
        tunnel_record_ratio = tunnel_records / total

        # Volume confidence avoids false-positives on 1-2 normal queries
        vol_conf = min(1.0, max(0.0, (total - 1) / 8.0)) if len(unique_subs) >= 2 else 0.0
        if len(unique_subs) <= 1 and tunnel_record_ratio < 0.5:
            vol_conf *= 0.25

        len_component = min(1.0, max(0.0, (mean_sub_len - 10.0) / 30.0))
        ent_component = min(1.0, max(0.0, (mean_sub_entropy - 2.4) / 1.5))
        bw_component = min(1.0, bytes_per_min / 1500.0)

        raw_score = (
            0.30 * unique_ratio
            + 0.25 * len_component
            + 0.20 * ent_component
            + 0.15 * tunnel_record_ratio
            + 0.10 * bw_component
        )
        tunneling_score = min(1.0, max(0.0, raw_score * max(vol_conf, 0.2 if tunnel_record_ratio >= 0.6 else 0.05)))
        if len(unique_subs) >= 5 and mean_sub_len >= 16 and mean_sub_entropy >= 3.0:
            tunneling_score = max(tunneling_score, raw_score)

        is_suspected = (
            tunneling_score >= 0.58
            and (len(unique_subs) >= 4 or (tunnel_record_ratio >= 0.5 and mean_sub_len >= 16))
        )

        results.append(
            TunnelingMetrics(
                apex_domain=apex,
                total_queries=total,
                unique_subdomains=len(unique_subs),
                unique_subdomain_ratio=round(unique_ratio, 6),
                total_subdomain_bytes=sub_bytes,
                bytes_per_min=round(bytes_per_min, 2),
                tunnel_record_ratio=round(tunnel_record_ratio, 6),
                mean_subdomain_len=round(mean_sub_len, 2),
                mean_subdomain_entropy=round(mean_sub_entropy, 4),
                tunneling_score=round(tunneling_score, 6),
                is_tunneling_suspected=is_suspected,
            )
        )

    results.sort(key=lambda m: (m.tunneling_score, m.total_subdomain_bytes), reverse=True)
    return {m.apex_domain: m for m in results}


def compute_nod_velocity(
    events: list[dict[str, Any]],
    seen_domains_map: dict[str, int] | None = None,
) -> NodStats:
    """Compute Newly Observed Domains (NOD) burst rate/min and high-entropy NOD counts."""
    if not events:
        return NodStats(
            total_nod_count=0,
            high_entropy_nod_count=0,
            nod_rate_per_min=0.0,
            high_entropy_nod_rate_per_min=0.0,
            nod_domains=[],
        )

    normed = sorted((normalize_log_entry(e) for e in events), key=lambda e: e["timestamp_ms"])
    known = dict(seen_domains_map or {})
    nod_domains: list[str] = []
    high_ent_count = 0

    for ev in normed:
        dom = ev["domain"]
        if not dom:
            continue
        prev_ts = known.get(dom)
        if prev_ts is None:
            known[dom] = ev["timestamp_ms"]
            nod_domains.append(dom)
            feats = extract_domain_features(dom)
            if feats.subdomain_entropy >= 3.2 or feats.longest_label_entropy >= 3.4:
                high_ent_count += 1

    min_ts = normed[0]["timestamp_ms"]
    max_ts = normed[-1]["timestamp_ms"]
    span_min = max((max_ts - min_ts) / 60_000.0, 1.0)
    total_nod = len(nod_domains)

    return NodStats(
        total_nod_count=total_nod,
        high_entropy_nod_count=high_ent_count,
        nod_rate_per_min=round(total_nod / span_min, 4),
        high_entropy_nod_rate_per_min=round(high_ent_count / span_min, 4),
        nod_domains=nod_domains[:100],
    )


def compute_latency_stats(events: list[dict[str, Any]]) -> LatencyStats:
    """Compute latency p50/p95/p99, cache hit rate, and upstream SERVFAIL spike flags."""
    if not events:
        return LatencyStats(
            sample_count=0,
            p50_ms=0.0,
            p95_ms=0.0,
            p99_ms=0.0,
            mean_ms=0.0,
            max_ms=0.0,
            cache_hit_count=0,
            cache_hit_rate=0.0,
            servfail_count=0,
            servfail_rate=0.0,
            servfail_spike=False,
        )

    normed = [normalize_log_entry(e) for e in events]
    latencies = np.asarray([max(0.0, float(e["latency_ms"])) for e in normed], dtype=np.float64)
    total = len(normed)
    cache_hits = sum(1 for e in normed if e["cached"])
    servfails = sum(1 for e in normed if e["rcode"] == "SERVFAIL")
    servfail_rate = servfails / total

    # Also detect window-level SERVFAIL spike
    servfail_spike = servfails >= 3 and servfail_rate >= 0.05
    if not servfail_spike and servfails >= 3:
        min_ts = min(e["timestamp_ms"] for e in normed)
        win_counts: dict[int, int] = defaultdict(int)
        for e in normed:
            w = int((e["timestamp_ms"] - min_ts) // 60_000)
            if e["rcode"] == "SERVFAIL":
                win_counts[w] += 1
        if win_counts and max(win_counts.values()) >= 5:
            servfail_spike = True

    return LatencyStats(
        sample_count=total,
        p50_ms=round(float(np.percentile(latencies, 50)), 3),
        p95_ms=round(float(np.percentile(latencies, 95)), 3),
        p99_ms=round(float(np.percentile(latencies, 99)), 3),
        mean_ms=round(float(np.mean(latencies)), 3),
        max_ms=round(float(np.max(latencies)), 3),
        cache_hit_count=cache_hits,
        cache_hit_rate=round(cache_hits / total, 6),
        servfail_count=servfails,
        servfail_rate=round(servfail_rate, 6),
        servfail_spike=servfail_spike,
    )


def compute_client_profiles(
    events: list[dict[str, Any]],
    domain_risks: dict[str, float] | None = None,
) -> dict[str, ClientProfile]:
    """Build per-client_ip behavioral and risk profiles."""
    if not events:
        return {}

    risks = domain_risks or {}
    by_client: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for raw in events:
        ev = normalize_log_entry(raw)
        by_client[ev["client_ip"]].append(ev)

    feat_cache: dict[str, DomainLexicalFeatures] = {}
    profiles: list[ClientProfile] = []

    for cip, cevs in by_client.items():
        q_count = len(cevs)
        blocked = sum(
            1
            for e in cevs
            if "block" in e["action"].lower() or "deny" in e["action"].lower()
        )
        nxd = sum(1 for e in cevs if e["rcode"] == "NXDOMAIN")
        entropies: list[float] = []
        ts_by_dom: dict[str, list[int]] = defaultdict(list)
        high_risk_doms: set[str] = set()
        max_risk = 0.0

        for e in cevs:
            dom = e["domain"]
            if not dom:
                continue
            if dom not in feat_cache:
                feat_cache[dom] = extract_domain_features(dom)
            entropies.append(feat_cache[dom].subdomain_entropy)
            ts_by_dom[dom].append(e["timestamp_ms"])
            r_score = float(risks.get(dom, 0.0))
            if r_score > max_risk:
                max_risk = r_score
            if r_score >= 0.65:
                high_risk_doms.add(dom)

        active_beacons = 0
        for dom_ts in ts_by_dom.values():
            if len(dom_ts) >= 6 and detect_beaconing(dom_ts).is_beacon:
                active_beacons += 1

        block_rate = blocked / q_count
        nxd_ratio = nxd / q_count
        mean_ent = float(np.mean(entropies)) if entropies else 0.0
        ent_norm = min(1.0, max(0.0, (mean_ent - 1.8) / 2.0))
        beacon_factor = min(1.0, active_beacons / 2.0)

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

        profiles.append(
            ClientProfile(
                client_ip=cip,
                query_count=q_count,
                blocked_count=blocked,
                block_rate=round(block_rate, 6),
                nxdomain_count=nxd,
                nxdomain_ratio=round(nxd_ratio, 6),
                mean_entropy=round(mean_ent, 4),
                active_beacon_count=active_beacons,
                high_risk_domain_count=len(high_risk_doms),
                max_domain_risk=round(max_risk, 6),
                risk_score=round(risk_score, 6),
            )
        )

    profiles.sort(key=lambda p: (p.risk_score, p.query_count), reverse=True)
    return {p.client_ip: p for p in profiles}


def classify_domain_taxonomy(
    domain: str,
    list_id: int = 0,
    action: str = "",
    features: DomainLexicalFeatures | None = None,
    beacon_score: float = 0.0,
    tunneling_score: float = 0.0,
    rule: str = "",
) -> str:
    """Classify a domain into one of the 8 canonical threat/traffic taxonomy categories."""
    feats = features or extract_domain_features(domain)
    dom_low = feats.domain
    rule_low = (rule or "").lower()
    action_low = (action or "").lower()

    if tunneling_score >= 0.58 or (
        feats.subdomain_len >= 36
        and feats.subdomain_entropy >= 3.25
        and feats.base_encoding_score >= 0.55
    ):
        return "Tunneling Suspected"

    if beacon_score >= 0.72:
        return "C2 Beacon"

    if (
        feats.subdomain_entropy >= 3.45
        or (feats.longest_label_entropy >= 3.55 and feats.digit_ratio >= 0.20)
        or feats.max_consonant_run >= 7
        or (feats.is_punycode and feats.tld_risk_weight >= 0.5)
        or any(kw in rule_low for kw in _MALWARE_RULE_KEYWORDS)
        or any(kw in dom_low for kw in ("malware", "botnet", "phish", "ransom"))
    ):
        return "Malware / DGA"

    if any(kw in dom_low or kw in rule_low for kw in _TELEMETRY_KEYWORDS):
        return "Telemetry"

    if any(kw in dom_low or kw in rule_low for kw in _TRACKER_KEYWORDS):
        return "Trackers"

    if any(kw in dom_low or kw in rule_low for kw in _ADWARE_KEYWORDS) or (
        ("block" in action_low or "deny" in action_low) and list_id > 0
    ):
        return "Adware"

    if feats.apex_domain in _SOCIAL_APEX or any(
        s in dom_low for s in ("facebook.", "tiktok.", "instagram.", "twitter.", "reddit.")
    ):
        return "Social"

    return "Clean"
