## Controller replay performance — `e7a9c4be66ea`

- Run: 2026-12-28T10:39:21.706998+00:00 ([workflow run](https://github.com/jarvis2f/netqmon/actions/runs/52277391881))
- Runner: Linux x86_64, 4 vCPU, `GitHub Actions 1000007786`
- Config: sessions=200000, devices=200, flow_batch=128, concurrency=2, idle=120s, memory_limit=2048MiB(enforced=True, method=systemd-run-user-scope+cpu), cpu_quota=200%, hot_session_max=268435456B, classifier=mock-classifierd
- Previous: `e7a9c4be66ea` (2026-12-25T08:49:41.278386+00:00) ([run](https://github.com/jarvis2f/netqmon/actions/runs/51757799191))

| Metric | Previous | Current | Change |
|---|---:|---:|---:|
| Throughput (sessions/s) | 2324.2 | 2459.1 | +5.8% (better) |
| Replay elapsed (s) | 86.1 | 81.3 | -5.5% (better) |
| ACK p95 (ms) | 258.8 | 246.0 | -4.9% (better) |
| Ingest CPU (% of one core) | 79.28 | 86.62 | +9.3% (worse) |
| Ingest CPU (core-seconds) | 68.19 | 70.51 | +3.4% (worse) |
| Idle CPU (% of one core) | 6.63 | 6.48 | -2.3% (better) |
| Ingest query p95, worst endpoint (ms) | 242.8 | 225.8 | -7.0% (better) |
| Ingest query max, worst endpoint (ms) | 2843.5 | 2016.2 | -29.1% (better) |
| Idle query p95, worst endpoint (ms) | 73.0 | 68.5 | -6.2% (better) |
| Memory peak (MiB) | 1308.8 | 1381.5 | +5.6% (worse) |
| Ingest memory sampled max current (MiB) | 1306.8 | 1381.4 | +5.7% (worse) |
| Ingest memory sampled max anon (MiB) | 1081.7 | 1144.7 | +5.8% (worse) |
| Idle memory last current (MiB) | 753.5 | 775.5 | +2.9% (worse) |
| Storage total (MiB) | 111.5 | 111.6 | +0.0% (flat) |
| Storage DB (MiB) | 71.4 | 71.4 | -0.0% (flat) |
| Storage traffic archive (MiB) | 40.1 | 40.2 | +0.1% (worse) |
| Maintenance max pause (ms) | 3049.0 | 2013.0 | -34.0% (better) |
| Slow telemetry batches (count) | 2 | 1 | -50.0%, 0.50× (better) |
| Replay errors + rejected rows | 0 | 0 | 0.0% (flat) |
| Query errors | 0 | 0 | 0.0% (flat) |

### Ingest query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 | Prev max (ms) | Cur max (ms) | Δ max |
|---|---:|---:|---:|---:|---:|---:|
| `/internal/applications?limit=50` | 73.0 | 60.9 | -16.7% (better) | 104.0 | 89.1 | -14.3% (better) |
| `/internal/clients?limit=50` | 82.5 | 68.9 | -16.4% (better) | 270.6 | 160.1 | -40.8% (better) |
| `/internal/flows?limit=20` | 68.2 | 53.9 | -21.0% (better) | 88.5 | 133.8 | +51.3%, 1.51× (worse) |
| `/internal/insights` | 242.8 | 225.8 | -7.0% (better) | 285.6 | 260.8 | -8.7% (better) |
| `/internal/overview?summary=true` | 65.8 | 52.7 | -20.0% (better) | 2843.5 | 2016.2 | -29.1% (better) |
| `/internal/traffic` | 53.0 | 52.1 | -1.8% (better) | 72.5 | 77.6 | +7.2% (worse) |

### Idle query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 |
|---|---:|---:|---:|
| `/internal/applications?limit=50` | 20.3 | 20.2 | -0.6% (better) |
| `/internal/clients?limit=50` | 27.2 | 27.5 | +1.3% (worse) |
| `/internal/flows?limit=20` | 25.8 | 21.2 | -17.8% (better) |
| `/internal/insights` | 73.0 | 68.5 | -6.2% (better) |
| `/internal/overview?summary=true` | 3.9 | 3.7 | -5.9% (better) |
| `/internal/traffic` | 5.2 | 5.8 | +11.5% (worse) |

- Worst ingest p95 endpoint: `/internal/insights`
- Archive files (sessions/contrib/traffic): 45/19/22
- Memory events: max=0, high=0, oom_kill=0
- Published history: [jarvis2f/netqmon@benchmark-results](https://github.com/jarvis2f/netqmon/blob/benchmark-results/latest.md)

