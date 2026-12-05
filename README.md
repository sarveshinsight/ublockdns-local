# Local UblockDNS

> **100% local, zero-telemetry DNS ad/tracker sinkhole & real-time query analytics dashboard** — Go (`miekg/dns` + `chi`) + React 19 + Recharts + SQLite WAL, runnable in one command.

## Impact & Key Metrics

- **5M-Domain Filtering in `100 MiB` RAM**: Multi-tier lookup pipeline combining custom `urlfilter` rules, a **100,000-entry LRU cache**, and a **5,000,000-capacity Bloom filter** (`1%` false-positive rate) backed by **SQLite WAL-mode** (`20 MB` cache, `50,000`-row batched inserts) under `GOMEMLIMIT=100MiB`.
- **11 Curated Blocklist Feeds with 24h Auto-Sync**: Aggregates HaGeZi (Multi/PRO/TIF/Fake), OISD (Big/Small/NSFW), Steven Black, Peter Lowe, AdGuard SDNS, and Dan Pollock lists with live config hot-reload without dropping DNS packets.
- **Real-Time Time-Series Analytics**: Tracks up to **5,000 recent query logs**, Top-10 queried/blocked leaderboards, and time-bucketed traffic metrics across **5 SQLite tables** served live at `http://localhost:8080`.

## Quick Start (One Command)

Prerequisites: **Docker Desktop** / **Docker Engine with Compose v2**.

```bash
git clone https://github.com/sarveshinsight/ublockdns-local.git && cd ublockdns-local && docker compose up --build -d
```

- **Analytics Dashboard & Rule Manager:** [http://localhost:8080](http://localhost:8080)
- **Local DNS Endpoint:** `127.0.0.1:10053` (UDP; mapped from container port `53/udp` to avoid conflicts with host port `53` services such as Windows `dnscache`)
- **Stop Services:** `docker compose down`

<details>
<summary>Alternative: Manual Docker CLI build & run</summary>

```bash
docker build -t local-ublockdns-ui .
docker run -d \
  --name local-ublockdns-ui \
  -v ${PWD}/config.yaml:/root/config.yaml \
  -v ublockdns_data:/root/data \
  -p 10053:53/udp \
  -p 8080:8080 \
  local-ublockdns-ui
```

</details>

## Architecture

```mermaid
flowchart LR
    Client["Device / Browser DNS"] -->|"UDP :53 (or Windows proxy 127.0.0.2:53 -> :10053)"| Resolver["Go DNS Resolver (miekg/dns)"]
    Resolver --> Custom["1. Custom Rules (urlfilter)"]
    Custom -->|"miss"| LRU["2. In-Memory LRU Cache (100k)"]
    LRU -->|"miss"| Bloom["3. Bloom Filter (5M @ 1% FP) -> SQLite"]

    Custom & LRU & Bloom -->|"Blocked"| Sinkhole["Return 0.0.0.0"]
    Bloom -->|"Allowed"| Upstream["Forward to Upstream DNS (1.1.1.1:853 / 9.9.9.9:853)"]

    Resolver -->|"Async batch logs"| DB[("SQLite WAL DB (./data/ublockdns.db)")]
    Updater["24h Midnight Blocklist Sync (11 Feeds)"] -->|"Hot-reload"| Bloom
    DB --> API["Go chi REST API (:8080)"]
    API --> UI["React 19 + Recharts Dashboard"]
```

## Highlights
- **100% Local**: No DNS queries are sent to external UblockDNS servers.
- **Dockerized Stack**: Go DNS server + React UI + SQLite persistence bundled via `docker compose up`.
- **Modern Dashboard**: Dark-mode dashboard with real-time stats, query logs, and per-domain drilldowns.
- **Timeseries Analytics**: Traffic volume graph with adjustable timeframes (Past Hour to Past Month) and leaderboards for Top Queried and Top Blocked domains.
- **Customizable & Live**: Add/remove blocklists, custom allow/block rules, and Upstream DNS settings via the UI without restarting.
- **Auto-Syncing**: Active blocklists are automatically re-downloaded and synced every 24 hours.
- **Native Windows Integration**: Includes native proxy scripts to bypass Windows port `53` restrictions and toggle system DNS.

## System-wide DNS Setup (Windows)

Windows natively runs the `dnscache` and `svchost.exe` services on port `53`, which prevents Docker from binding directly to port `53` without breaking Windows Networking.

Because of this, the container exposes the DNS server on **UDP port 10053**. To use this as your system-wide DNS server on Windows without third-party apps:

1. Build the lightweight Go proxy:
   ```bash
   cd cmd/proxy && go build -o proxy.exe
   ```
2. Double-click **`Start-UblockDNS.bat`**:
   - Runs `proxy.exe` on `127.0.0.2:53` and forwards system DNS queries to the Docker container on `10053/udp`.
   - Updates your Windows Network Adapter to point to this local DNS server.
3. Use the **ENABLE** and **DISABLE** controls on your dashboard to toggle the proxy at any time.

## Configuration

`config.yaml` controls `upstream_dns`, `listen_addr`, active `blocklists`, and `custom_rules`. You can edit it manually or update settings directly from the Dashboard UI (which persists changes to `config.yaml` and hot-reloads the filtering engine).

## Tech Stack

- **Backend**: Go (`github.com/miekg/dns`, `github.com/go-chi/chi/v5`, `modernc.org/sqlite`)
- **Filtering**: `AdguardTeam/urlfilter`, `bits-and-blooms/bloom/v3`, `hashicorp/golang-lru/v2`
- **Frontend**: React 19 + Vite + Recharts + Lucide icons
