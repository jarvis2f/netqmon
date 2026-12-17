# Netqmon Controller Demo Mode

This directory contains configuration, deployment files, and instructions for running `netqmon-controller` in **Demo Mode**.

Demo Mode runs `netqmon-collector` as a single self-contained, read-only Rust service (serving both the static Vite UI bundle and internal APIs):
- **No Agent Required**: Works independently without connecting real OpenWrt/Linux agents.
- **No Classifier Daemon & Offline Self-Contained**: Runs without `classifier-manager`, `classifierd`, License checks, Cloud recognition reporting, GeoIP downloads, MAC dataset downloads, or GitHub release checks.
- **Built-in Synthetic 7-Day Storage Engine**: On startup, `netqmon-collector` resets the runtime demo directory and synthesizes 7 days of realistic traffic across `internet`, `internal`, and `tunnel` scopes into SQLite (control plane) + local `TrafficEngine` (journal + Parquet cold archive + projections).
- **Continuous Runtime Freshness**: A background task appends 1 minute of synthetic traffic every minute; the production storage maintenance tasks run on the same 60-second cadence (compaction every 5 minutes) with a 7-day retention policy, so Parquet archives stay compact, retired history is reclaimed, and charts and flows stay live and bounded in memory and disk.
- **Offline GeoIP & Metadata**: Built-in `DemoGeoProvider` supplies deterministic country/city/coordinate/ASN records for all synthetic public destinations so the Destinations world map renders immediately without outbound network access. The synthetic Gateway WAN address (`203.0.113.42`, an RFC 5737 documentation address) resolves to the same provider so the map source marker, client topology, and Gateway detail all show a located gateway.
- **Synthetic Traffic Behaviors**: Demo Mode publishes a deterministic 10-minute Internet behavior window (`sustained_download`, `sustained_upload`, `multi_peer_upload`, `device_multi_peer_upload`) plus persisted episode history, so the Insights Behaviors tab and the client Behaviors panel render complete coverage without running the live scheduler, which only reacts to committed agent ingest.
- **Realtime Simulation**: Generates smooth multi-octave live SSE throughput snapshots and 15-minute history curves across all traffic scopes.
- **Full Read-Only Protection**: Blocks changes (`POST`, `PUT`, `DELETE`, `PATCH`) with HTTP 403 `demo_read_only` at both the public UI router and internal API. The only POST exception is `/api/policies/preview`, a bounded, side-effect-free policy evaluation requiring a same-origin request.
- **Traffic Policy Examples**: Shows device total rate limits (`client_total_limit`), application blocking, application allow rules, and a disabled client block in an isolated in-memory policy store. Visitors can inspect rules and preview decisions; create, edit, toggle, delete, and republish actions are disabled. `NETQMON_POLICY_DATABASE_PATH` is ignored in Demo Mode.
- **Bypassed Auth**: `/api/auth/me` returns an anonymous Demo user with `demo_mode: true`; `/settings`, `/login`, and `/setup` redirect to `/netqmon`, and `/api/settings/*` returns HTTP 404.
- **Isolated Network Footprint**: Exposes only port `3000` (Axum UI + API). Ingestion listener port `8090` is disabled.

---

## Architecture

```text
Internet / Cloudflare Reverse Proxy
                 ↓
   Port 3000 (Axum UI + Public API)
                 ↓
   127.0.0.1:8091 (Internal API)
                 ↓
 SQLite Control Plane (/data/netqmon-demo.db)
 + Local TrafficEngine (/data/traffic)
```

---

## Quick Start (Docker Compose)

From `deploy/demo`:

```bash
docker compose up -d --build
```

Access the UI at `http://localhost:3000`.

---

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `NETQMON_DEMO_MODE` | `false` | Set to `true` or `1` to activate Demo Mode. |
| `NETQMON_UI_ADDR` | `0.0.0.0:3000` | Public address for the static Vite UI and `/api/*` endpoints (`off` disables UI listener). |
| `NETQMON_UI_DIST_DIR` | `/app/ui` | Directory containing the built Vite UI bundle (`apps/controller-ui/dist`). |
| `NETQMON_COLLECTOR_INTERNAL_ADDR` | `127.0.0.1:8091` | Loopback address for the internal query API. |
| `NETQMON_COLLECTOR_DATABASE_PATH` | `/data/netqmon-demo.db` | Runtime SQLite control-plane database (reset on every start). |
| `NETQMON_TRAFFIC_DATA_DIR` | `/data/traffic` | Runtime local `TrafficEngine` directory (reset on every start). |

---

## Local Development & Regression Verification

To run the full Demo server locally (serving the built Vite bundle directly from Rust):

```bash
pnpm --filter @netqmon/controller-ui build
NETQMON_DEMO_MODE=true \
NETQMON_UI_ADDR=127.0.0.1:3000 \
NETQMON_UI_DIST_DIR=./apps/controller-ui/dist \
NETQMON_COLLECTOR_DATABASE_PATH=./target/netqmon-demo.db \
NETQMON_TRAFFIC_DATA_DIR=./target/netqmon-demo-traffic \
cargo run --package netqmon-collector
```

To run the dedicated Demo Playwright browser suite against the real Rust Collector + Vite bundle:

```bash
# On macOS, prefix with NETQMON_DEMO_LIBRARY_PATH=/opt/homebrew/lib
# when required by the local nDPI installation.
pnpm --filter @netqmon/controller-ui e2e:demo
```
