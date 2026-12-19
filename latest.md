## Controller replay performance — `88fb6a6a5e7d`

- Run: 2026-12-19T05:20:56.149650+00:00 ([workflow run](https://github.com/jarvis2f/netqmon/actions/runs/50446982483))
- Runner: Linux x86_64, 4 vCPU, `GitHub Actions 1000006573`
- Config: sessions=200000, devices=200, flow_batch=128, concurrency=2, idle=120s, memory_limit=2048MiB(enforced=True, method=systemd-run-user-scope+cpu), cpu_quota=200%, hot_session_max=268435456B, classifier=mock-classifierd
- Previous: `88fb6a6a5e7d` (2026-12-19T05:12:26.497975+00:00) ([run](https://github.com/jarvis2f/netqmon/actions/runs/50446965651))

| Metric | Previous | Current | Change |
|---|---:|---:|---:|
| Throughput (sessions/s) | 2054.3 | 2244.3 | +9.2% (better) |
| Replay elapsed (s) | 97.4 | 89.1 | -8.5% (better) |
| ACK p95 (ms) | 301.5 | 257.9 | -14.5% (better) |
| Ingest CPU (% of one core) | 83.28 | 77.14 | -7.4% (better) |
| Ingest CPU (core-seconds) | 81.21 | 68.98 | -15.1% (better) |
| Idle CPU (% of one core) | 7.01 | 6.34 | -9.6% (better) |
| Ingest query p95, worst endpoint (ms) | 250.8 | 234.8 | -6.4% (better) |
| Ingest query max, worst endpoint (ms) | 2985.5 | 2012.6 | -32.6% (better) |
| Idle query p95, worst endpoint (ms) | 96.9 | 83.8 | -13.5% (better) |
| Memory peak (MiB) | 1219.7 | 1280.0 | +4.9% (worse) |
| Ingest memory sampled max current (MiB) | 1219.7 | 1278.0 | +4.8% (worse) |
| Ingest memory sampled max anon (MiB) | 1012.9 | 1068.8 | +5.5% (worse) |
| Idle memory last current (MiB) | 739.0 | 729.4 | -1.3% (better) |
| Storage total (MiB) | 111.6 | 111.6 | +0.0% (flat) |
| Storage DB (MiB) | 71.4 | 71.5 | +0.1% (worse) |
| Storage traffic archive (MiB) | 40.2 | 40.2 | -0.0% (flat) |
| Maintenance max pause (ms) | 3149.0 | 2039.0 | -35.2% (better) |
| Slow telemetry batches (count) | 2 | 2 | 0.0% (flat) |
| Replay errors + rejected rows | 0 | 0 | 0.0% (flat) |
| Query errors | 0 | 0 | 0.0% (flat) |

### Ingest query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 | Prev max (ms) | Cur max (ms) | Δ max |
|---|---:|---:|---:|---:|---:|---:|
| `/internal/applications?limit=50` | 92.7 | 74.1 | -20.0% (better) | 182.6 | 244.1 | +33.6% (worse) |
| `/internal/clients?limit=50` | 88.1 | 114.0 | +29.3% (worse) | 120.9 | 2012.6 | +1565.1%, 16.65× (worse) |
| `/internal/flows?limit=20` | 74.6 | 73.9 | -0.9% (better) | 482.1 | 224.7 | -53.4%, 0.47× (better) |
| `/internal/insights` | 250.8 | 234.8 | -6.4% (better) | 309.7 | 443.4 | +43.2% (worse) |
| `/internal/overview?summary=true` | 66.5 | 75.0 | +12.8% (worse) | 2985.5 | 210.2 | -93.0%, 0.07× (better) |
| `/internal/traffic` | 69.2 | 62.3 | -10.0% (better) | 96.3 | 199.7 | +107.3%, 2.07× (worse) |

### Idle query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 |
|---|---:|---:|---:|
| `/internal/applications?limit=50` | 27.1 | 23.8 | -12.2% (better) |
| `/internal/clients?limit=50` | 32.6 | 27.9 | -14.4% (better) |
| `/internal/flows?limit=20` | 13.9 | 13.5 | -3.2% (better) |
| `/internal/insights` | 96.9 | 83.8 | -13.5% (better) |
| `/internal/overview?summary=true` | 4.0 | 3.7 | -8.1% (better) |
| `/internal/traffic` | 6.6 | 6.0 | -10.4% (better) |

- Worst ingest p95 endpoint: `/internal/insights`
- Archive files (sessions/contrib/traffic): 45/17/22
- Memory events: max=0, high=0, oom_kill=0
- Published history: [jarvis2f/netqmon@benchmark-results](https://github.com/jarvis2f/netqmon/blob/benchmark-results/latest.md)

