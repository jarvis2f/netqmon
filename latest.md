## Controller replay performance — `0eb22b4a256e`

- Run: 2026-12-20T14:34:44.506336+00:00 ([workflow run](https://github.com/jarvis2f/netqmon/actions/runs/50637976039))
- Runner: Linux x86_64, 4 vCPU, `GitHub Actions 1000006716`
- Config: sessions=200000, devices=200, flow_batch=128, concurrency=2, idle=120s, memory_limit=2048MiB(enforced=True, method=systemd-run-user-scope+cpu), cpu_quota=200%, hot_session_max=268435456B, classifier=mock-classifierd
- Previous: `b5b8440cdadb` (2026-12-20T14:15:14.376934+00:00) ([run](https://github.com/jarvis2f/netqmon/actions/runs/50635891179))

| Metric | Previous | Current | Change |
|---|---:|---:|---:|
| Throughput (sessions/s) | 2472.6 | 1958.2 | -20.8% (worse) |
| Replay elapsed (s) | 80.9 | 102.1 | +26.3% (worse) |
| ACK p95 (ms) | 239.9 | 316.6 | +32.0% (worse) |
| Ingest CPU (% of one core) | 90.57 | 76.40 | -15.6% (better) |
| Ingest CPU (core-seconds) | 73.38 | 78.00 | +6.3% (worse) |
| Idle CPU (% of one core) | 6.10 | 8.03 | +31.6% (worse) |
| Ingest query p95, worst endpoint (ms) | 221.4 | 266.2 | +20.2% (worse) |
| Ingest query max, worst endpoint (ms) | 2246.7 | 2162.8 | -3.7% (better) |
| Idle query p95, worst endpoint (ms) | 70.5 | 80.0 | +13.5% (worse) |
| Memory peak (MiB) | 1384.6 | 1255.4 | -9.3% (better) |
| Ingest memory sampled max current (MiB) | 1382.6 | 1255.2 | -9.2% (better) |
| Ingest memory sampled max anon (MiB) | 1136.2 | 1041.9 | -8.3% (better) |
| Idle memory last current (MiB) | 772.6 | 736.7 | -4.7% (better) |
| Storage total (MiB) | 110.8 | 111.6 | +0.7% (worse) |
| Storage DB (MiB) | 70.6 | 71.4 | +1.2% (worse) |
| Storage traffic archive (MiB) | 40.2 | 40.1 | -0.1% (better) |
| Maintenance max pause (ms) | 2248.0 | 2115.0 | -5.9% (better) |
| Slow telemetry batches (count) | 2 | 2 | 0.0% (flat) |
| Replay errors + rejected rows | 0 | 0 | 0.0% (flat) |
| Query errors | 0 | 0 | 0.0% (flat) |

### Ingest query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 | Prev max (ms) | Cur max (ms) | Δ max |
|---|---:|---:|---:|---:|---:|---:|
| `/internal/applications?limit=50` | 55.9 | 89.9 | +61.0%, 1.61× (worse) | 112.0 | 582.1 | +419.5%, 5.20× (worse) |
| `/internal/clients?limit=50` | 62.3 | 137.2 | +120.1%, 2.20× (worse) | 291.3 | 572.3 | +96.5%, 1.96× (worse) |
| `/internal/flows?limit=20` | 44.7 | 101.9 | +127.9%, 2.28× (worse) | 67.4 | 2162.8 | +3109.3%, 32.09× (worse) |
| `/internal/insights` | 221.4 | 266.2 | +20.2% (worse) | 255.1 | 406.6 | +59.4%, 1.59× (worse) |
| `/internal/overview?summary=true` | 46.0 | 131.2 | +184.9%, 2.85× (worse) | 217.4 | 360.1 | +65.7%, 1.66× (worse) |
| `/internal/traffic` | 47.3 | 72.2 | +52.7%, 1.53× (worse) | 2246.7 | 362.3 | -83.9%, 0.16× (better) |

### Idle query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 |
|---|---:|---:|---:|
| `/internal/applications?limit=50` | 22.1 | 31.2 | +41.3% (worse) |
| `/internal/clients?limit=50` | 29.3 | 33.4 | +14.1% (worse) |
| `/internal/flows?limit=20` | 12.3 | 21.7 | +76.2%, 1.76× (worse) |
| `/internal/insights` | 70.5 | 80.0 | +13.5% (worse) |
| `/internal/overview?summary=true` | 3.9 | 4.4 | +14.2% (worse) |
| `/internal/traffic` | 5.8 | 6.9 | +19.6% (worse) |

- Worst ingest p95 endpoint: `/internal/insights`
- Archive files (sessions/contrib/traffic): 45/17/22
- Memory events: max=0, high=0, oom_kill=0
- Published history: [jarvis2f/netqmon@benchmark-results](https://github.com/jarvis2f/netqmon/blob/benchmark-results/latest.md)

