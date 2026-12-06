# Local uBlockDNS & Real-Time Threat Detection Engine

> **100% local, privacy-preserving DNS ad/tracker sinkhole & real-time DuckDB anomaly detection console** — Go (`miekg/dns` + `chi`) + Python (`DuckDB` + `scikit-learn` + `FastAPI`) + React 19 (`Console` design system).

## Key Architecture & Capabilities

- **5M-Domain Filtering Under `100 MiB` RAM**: Three-tier lookup pipeline combining `urlfilter` custom/whitelist (`@@`) rules, a `100,000`-entry LRU cache with `list_id` attribution, and a `5,000,000`-capacity Bloom filter (`bloom.bin`, `1%` FP rate) backed by SQLite WAL (`PRAGMA` tuned) with atomic staging-table swaps (`blocklist_domains_staging`).
- **Real-Time DuckDB & Machine Learning Pipeline (`analytics/`)**: Streams live DNS query events from Go over Server-Sent Events (`/api/stream/queries`) with SQLite WAL hydration into **DuckDB**, computing rolling window **subdomain Shannon entropy**, **NXDOMAIN spike z-scores**, **periodic C2 beaconing CV/regularity**, **DNS tunneling unique-subdomain/record ratios**, **NOD velocity**, **latency percentiles (`p50`/`p95`/`p99`)**, and **per-client risk scores**, scored continuously by unsupervised **Isolation Forest** + **Page-Hinkley / BOCPD online change-point detection**.
- **Hardened Local Security**:
  - Defaults Go API listener to `127.0.0.1:8080` (`UBLOCKDNS_API_ADDR` overrides in Docker) with `Host` header allowlisting (`UBLOCKDNS_ALLOWED_HOSTS`), strict Origin/CORS validation, CSP (`'self'`), `nosniff`/`DENY` headers, and optional **PBKDF2-SHA256** dashboard passcode lock (`HttpOnly` `SameSite=Strict` HMAC sessions + `429` login rate limiting).
  - Keeps the Python ML API (`:8090`) **internal-only** inside the Docker network (`expose: 8090`), accessible strictly through the authenticated Go reverse proxy (`/api/analytics/*`).
  - Protects blocklist downloads (`internal/updater`) against SSRF (HTTPS only, public IP dial/redirect verification, `50 MiB` size limit, SHA-256 feed hashing) and validates Windows `ublockdns://enable|disable` protocol arguments prior to UAC elevation.
- **Console Graphite UI (`web/`)**: Stepped graphite 3-surface UI (`Host Grotesk` + self-hosted tabular slashed-zero `Atkinson Hyperlegible Mono`, local deterministic domain monograms with zero external requests), URL-synced **Overview**, **Threat lab**, and **Query stream** views.

## Quick Start (Docker Compose)

Prerequisites: **Docker Desktop** / **Docker Engine with Compose v2**.

```bash
git clone https://github.com/sarveshinsight/ublockdns-local.git
cd ublockdns-local
docker compose up --build -d
```

- **Web Console & Threat Lab:** `http://localhost:8080` (`?view=threats` for ML telemetry)
- **Local DNS Resolver:** `127.0.0.1:10053` (`53/udp` and `53/tcp` mapped to `10053` to avoid host port `53` conflicts such as Windows `dnscache`)
- **Stop Stack:** `docker compose down`

## Architecture

```mermaid
flowchart LR
    Client["Device / Browser DNS"] -->|"UDP/TCP :10053 (or Windows proxy 127.0.0.2:53)"| Resolver["Go DNS Resolver (miekg/dns)"]
    Resolver --> Custom["1. Custom & @@ Rules (urlfilter)"]
    Custom -->|"miss"| LRU["2. In-Memory LRU Cache (100k)"]
    LRU -->|"miss"| Bloom["3. Binary Bloom Filter (5M) -> SQLite WAL"]

    Custom & LRU & Bloom -->|"Blocked"| Sinkhole["Sinkhole Response"]
    Bloom -->|"Allowed"| Upstream["Concurrent DoT/DNS Forwarder"]

    Resolver -->|"Batched writes"| DB[("SQLite WAL (ublockdns.db)")]
    Resolver -->|"Live SSE /api/stream/queries"| ML["Python Sidecar (:8090 internal)"]
    DB -->|"RO WAL hydration"| ML
    ML --> DuckDB[("DuckDB Feature & Alert Store")]
    DuckDB --> IF["Isolation Forest + Page-Hinkley / BOCPD"]
    IF -->|"Go Auth Proxy /api/analytics/*"| API["Go chi REST API (:8080)"]
    DB --> API
    API --> UI["React 19 Console & Threat Lab"]
```

## Development & Testing

- **Go Tests (with race detector):**
  ```bash
  go vet ./...
  go test -race -count=1 ./...
  ```
- **Python ML Pipeline Tests (`analytics/`):**
  ```bash
  cd analytics
  pip install -r requirements.txt
  PYTHONPATH=src pytest -v
  ```
- **Frontend Lint & Build (`web/`):**
  ```bash
  cd web
  npm ci
  npm run lint && npm run build
  ```

## System-wide DNS Setup (Windows)

1. Build the local forwarding proxy:
   ```powershell
   cd cmd/proxy; go build -o proxy.exe
   ```
2. Run **`Start-UblockDNS.bat`** (validates the `ublockdns://enable` protocol invocation before UAC elevation, forwards `127.0.0.2:53` -> `127.0.0.1:10053`, and sets the adapter DNS).
3. Use the **Enable proxy** and **Disable proxy** buttons in the console rail or invoke `UblockDNS-ProtocolHandler.ps1`.

## Configuration

`config.yaml` stores `upstream_dns`, `listen_addr`, active `blocklists`, and `custom_rules` (validated against SSRF rules and persisted atomically with `0600` permissions). Environment variables:
- `UBLOCKDNS_API_ADDR`: API bind address (default `127.0.0.1:8080`; Docker Compose sets `0.0.0.0:8080`)
- `UBLOCKDNS_ANALYTICS_URL`: Upstream Python ML URL (default `http://127.0.0.1:8090`; Docker Compose sets `http://analytics:8090`)
- `UBLOCKDNS_STREAM_TOKEN`: Shared bearer token protecting `/api/stream/*` service-to-service SSE ingestion
- `UBLOCKDNS_ALLOWED_HOSTS`: Comma-separated allowed HTTP `Host` headers
