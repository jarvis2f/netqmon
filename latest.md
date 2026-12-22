## Controller replay performance — `a43a706ae9eb`

- Run: 2026-12-22T03:47:00.047775+00:00 ([workflow run](https://github.com/jarvis2f/netqmon/actions/runs/50965752120))
- Runner: Linux x86_64, 4 vCPU, `GitHub Actions 1000006976`
- Config: sessions=200000, devices=200, flow_batch=128, concurrency=2, idle=120s, memory_limit=2048MiB(enforced=True, method=systemd-run-user-scope+cpu), cpu_quota=200%, hot_session_max=268435456B, classifier=mock-classifierd
- Previous: `26ab8bd46bfd` (2026-12-21T13:48:20.705818+00:00) ([run](https://github.com/jarvis2f/netqmon/actions/runs/50814326605))

| Metric | Previous | Current | Change |
|---|---:|---:|---:|
| Throughput (sessions/s) | 4167.4 | 2264.6 | -45.7% (worse) |
| Replay elapsed (s) | 48.0 | 88.3 | +84.0%, 1.84× (worse) |
| ACK p95 (ms) | 227.2 | 302.2 | +33.0% (worse) |
| Ingest CPU (% of one core) | 101.18 | 101.66 | +0.5% (worse) |
| Ingest CPU (core-seconds) | 48.68 | 90.00 | +84.9%, 1.85× (worse) |
| Idle CPU (% of one core) | 9.11 | 8.56 | -6.0% (better) |
| Ingest query p95, worst endpoint (ms) | 269.8 | 302.4 | +12.1% (worse) |
| Ingest query max, worst endpoint (ms) | 303.6 | 2840.5 | +835.7%, 9.36× (worse) |
| Idle query p95, worst endpoint (ms) | 136.1 | 36.6 | -73.1%, 0.27× (better) |
| Memory peak (MiB) | 1646.4 | 1312.6 | -20.3% (better) |
| Ingest memory sampled max current (MiB) | 1187.8 | 1310.1 | +10.3% (worse) |
| Ingest memory sampled max anon (MiB) | 953.0 | 1097.4 | +15.1% (worse) |
| Idle memory last current (MiB) | 848.7 | 752.9 | -11.3% (better) |
| Storage total (MiB) | 109.8 | 110.8 | +0.9% (worse) |
| Storage DB (MiB) | 71.4 | 70.7 | -1.0% (better) |
| Storage traffic archive (MiB) | 38.4 | 40.1 | +4.6% (worse) |
| Maintenance max pause (ms) | 4145.0 | 3025.0 | -27.0% (better) |
| Slow telemetry batches (count) | 0 | 2 | — |
| Replay errors + rejected rows | 0 | 0 | 0.0% (flat) |
| Query errors | 0 | 0 | 0.0% (flat) |

### Ingest query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 | Prev max (ms) | Cur max (ms) | Δ max |
|---|---:|---:|---:|---:|---:|---:|
| `/internal/applications?limit=50` | 62.8 | 59.4 | -5.4% (better) | 121.3 | 69.1 | -43.0% (better) |
| `/internal/clients?limit=50` | 54.1 | 57.1 | +5.6% (worse) | 95.6 | 107.3 | +12.3% (worse) |
| `/internal/flows?limit=20` | 32.5 | 36.5 | +12.4% (worse) | 57.8 | 58.9 | +1.9% (worse) |
| `/internal/insights` | 269.8 | 302.4 | +12.1% (worse) | 303.6 | 340.4 | +12.1% (worse) |
| `/internal/overview?summary=true` | 20.1 | 33.0 | +64.4%, 1.64× (worse) | 40.4 | 2840.5 | +6925.7%, 70.26× (worse) |
| `/internal/traffic` | 46.2 | 30.9 | -33.1% (better) | 88.2 | 47.0 | -46.8% (better) |

### Idle query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 |
|---|---:|---:|---:|
| `/internal/applications?limit=50` | 26.5 | 24.3 | -8.5% (better) |
| `/internal/clients?limit=50` | 24.8 | 36.6 | +47.6% (worse) |
| `/internal/flows?limit=20` | 19.9 | 30.6 | +53.8%, 1.54× (worse) |
| `/internal/insights` | 136.1 | 10.1 | -92.6%, 0.07× (better) |
| `/internal/overview?summary=true` | 3.5 | 5.2 | +49.4% (worse) |
| `/internal/traffic` | 5.0 | 8.0 | +58.8%, 1.59× (worse) |

- Worst ingest p95 endpoint: `/internal/insights`
- Archive files (sessions/contrib/traffic): 45/17/22
- Memory events: max=0, high=0, oom_kill=0
- Published history: [jarvis2f/netqmon@benchmark-results](https://github.com/jarvis2f/netqmon/blob/benchmark-results/latest.md)

