"""Pydantic schemas and event normalization helpers matching the Go stream contract."""

from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

_SPEED_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*(ns|us|µs|μs|ms|s)?\s*$", re.I)


class LogEntry(BaseModel):
    """DNS query log entry emitted by the Go resolver stream."""

    model_config = ConfigDict(extra="ignore")

    id: int = 0
    timestamp_ms: int = 0
    client_ip: str = "127.0.0.1"
    domain: str
    type: str = "A"
    rcode: str = "NOERROR"
    action: str = "allow"
    speed: str = ""
    latency_ms: float | None = None
    seen: str = ""
    rule: str = ""
    list_id: int = 0
    cached: bool = False
    answer_count: int = 0


class IngestBatchRequest(BaseModel):
    """Wrapper payload accepted by POST /api/ml/ingest."""

    events: list[LogEntry] = Field(default_factory=list)
    queries: list[LogEntry] = Field(default_factory=list)


def parse_timestamp_ms(timestamp_ms: int | float | None, seen: str | None) -> int:
    """Resolve event timestamp in epoch milliseconds."""
    if timestamp_ms is not None and float(timestamp_ms) > 0:
        val = int(timestamp_ms)
        # Heuristic: if caller passed epoch seconds (< 10^11), convert to ms.
        if val < 100_000_000_000:
            val *= 1000
        return val
    if seen:
        raw = seen.strip()
        if raw.isdigit():
            val = int(raw)
            return val * 1000 if val < 100_000_000_000 else val
        for candidate in (raw, raw.replace("Z", "+00:00")):
            try:
                dt = datetime.fromisoformat(candidate)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return int(dt.timestamp() * 1000)
            except ValueError:
                pass
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f"):
            try:
                dt = datetime.strptime(raw, fmt).replace(tzinfo=timezone.utc)
                return int(dt.timestamp() * 1000)
            except ValueError:
                pass
    return int(time.time() * 1000)


def parse_latency_ms(latency_ms: float | None, speed: str | None) -> float:
    """Resolve query latency in milliseconds from explicit float or Go speed string."""
    if latency_ms is not None and latency_ms >= 0:
        return float(latency_ms)
    if not speed:
        return 0.0
    lowered = speed.strip().lower()
    if lowered in {"cache", "cached", "blocked", "block", "0"}:
        return 0.0
    match = _SPEED_RE.match(lowered)
    if not match:
        return 0.0
    value = float(match.group(1))
    unit = (match.group(2) or "ms").lower()
    if unit == "ns":
        return value / 1_000_000.0
    if unit in {"us", "µs", "μs"}:
        return value / 1000.0
    if unit == "s":
        return value * 1000.0
    return value


def normalize_log_entry(raw: LogEntry | dict[str, Any]) -> dict[str, Any]:
    """Normalize a LogEntry or raw dict into a canonical internal event dict."""
    data = raw.model_dump() if isinstance(raw, LogEntry) else dict(raw)
    domain = str(data.get("domain", "")).strip().lower().rstrip(".")
    action = str(data.get("action") or "allow").strip()
    speed = str(data.get("speed") or "").strip()
    rcode = str(data.get("rcode") or "").strip().upper()
    if not rcode:
        act_low = action.lower()
        if "nxdomain" in act_low:
            rcode = "NXDOMAIN"
        elif "servfail" in act_low:
            rcode = "SERVFAIL"
        else:
            rcode = "NOERROR"

    cached = bool(data.get("cached", False))
    if not cached and ("cache" in speed.lower() or "cache" in action.lower()):
        cached = True

    ts_ms = parse_timestamp_ms(data.get("timestamp_ms"), data.get("seen"))
    latency = parse_latency_ms(data.get("latency_ms"), speed)

    return {
        "id": int(data.get("id") or 0),
        "timestamp_ms": ts_ms,
        "client_ip": str(data.get("client_ip") or "127.0.0.1").strip() or "127.0.0.1",
        "domain": domain,
        "type": str(data.get("type") or "A").strip().upper() or "A",
        "rcode": rcode,
        "action": action,
        "speed": speed,
        "latency_ms": float(latency),
        "seen": str(data.get("seen") or ""),
        "rule": str(data.get("rule") or ""),
        "list_id": int(data.get("list_id") or 0),
        "cached": cached,
        "answer_count": int(data.get("answer_count") or 0),
    }
