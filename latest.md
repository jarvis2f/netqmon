## Controller replay performance — `e601de3f8e6e`

- Run: 2026-12-24T03:45:29.657098+00:00 ([workflow run](https://github.com/jarvis2f/netqmon/actions/runs/51502805539))
- Runner: Linux x86_64, 4 vCPU, `GitHub Actions 1000007219`
- Config: sessions=200000, devices=200, flow_batch=128, concurrency=2, idle=120s, memory_limit=2048MiB(enforced=True, method=systemd-run-user-scope+cpu), cpu_quota=200%, hot_session_max=268435456B, classifier=mock-classifierd
- Previous: `5ba6a8c4c4cc` (2026-12-23T13:36:41.387448+00:00) ([run](https://github.com/jarvis2f/netqmon/actions/runs/51345214435))

| Metric | Previous | Current | Change |
|---|---:|---:|---:|
| Throughput (sessions/s) | 2605.1 | 2460.1 | -5.6% (worse) |
| Replay elapsed (s) | 76.8 | 81.3 | +5.9% (worse) |
| ACK p95 (ms) | 240.0 | 286.1 | +19.2% (worse) |
| Ingest CPU (% of one core) | 88.76 | 100.90 | +13.7% (worse) |
| Ingest CPU (core-seconds) | 68.18 | 82.18 | +20.5% (worse) |
| Idle CPU (% of one core) | 5.63 | 7.58 | +34.6% (worse) |
| Ingest query p95, worst endpoint (ms) | 217.2 | 260.3 | +19.9% (worse) |
| Ingest query max, worst endpoint (ms) | 2658.2 | 2518.5 | -5.3% (better) |
| Idle query p95, worst endpoint (ms) | 42.6 | 79.4 | +86.5%, 1.86× (worse) |
| Memory peak (MiB) | 1451.1 | 1359.0 | -6.3% (better) |
| Ingest memory sampled max current (MiB) | 1449.1 | 1357.0 | -6.4% (better) |
| Ingest memory sampled max anon (MiB) | 1201.9 | 1131.9 | -5.8% (better) |
| Idle memory last current (MiB) | 763.1 | 736.4 | -3.5% (better) |
| Storage total (MiB) | 111.6 | 111.0 | -0.6% (better) |
| Storage DB (MiB) | 71.5 | 70.8 | -0.9% (better) |
| Storage traffic archive (MiB) | 40.1 | 40.2 | +0.0% (flat) |
| Maintenance max pause (ms) | 2754.0 | 2518.0 | -8.6% (better) |
| Slow telemetry batches (count) | 2 | 2 | 0.0% (flat) |
| Replay errors + rejected rows | 0 | 0 | 0.0% (flat) |
| Query errors | 0 | 0 | 0.0% (flat) |

### Ingest query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 | Prev max (ms) | Cur max (ms) | Δ max |
|---|---:|---:|---:|---:|---:|---:|
| `/internal/applications?limit=50` | 58.9 | 40.6 | -31.0% (better) | 139.0 | 89.8 | -35.4% (better) |
| `/internal/clients?limit=50` | 66.7 | 63.6 | -4.6% (better) | 110.6 | 76.1 | -31.2% (better) |
| `/internal/flows?limit=20` | 53.4 | 38.0 | -28.9% (better) | 123.6 | 95.0 | -23.2% (better) |
| `/internal/insights` | 217.2 | 260.3 | +19.9% (worse) | 268.5 | 288.8 | +7.6% (worse) |
| `/internal/overview?summary=true` | 45.4 | 33.0 | -27.4% (better) | 2658.2 | 56.2 | -97.9%, 0.02× (better) |
| `/internal/traffic` | 45.4 | 35.2 | -22.6% (better) | 280.3 | 2518.5 | +798.5%, 8.99× (worse) |

### Idle query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 |
|---|---:|---:|---:|
| `/internal/applications?limit=50` | 18.0 | 19.1 | +5.9% (worse) |
| `/internal/clients?limit=50` | 25.6 | 33.4 | +30.4% (worse) |
| `/internal/flows?limit=20` | 17.6 | 25.6 | +45.1% (worse) |
| `/internal/insights` | 42.6 | 79.4 | +86.5%, 1.86× (worse) |
| `/internal/overview?summary=true` | 3.7 | 4.3 | +17.2% (worse) |
| `/internal/traffic` | 5.2 | 6.8 | +32.0% (worse) |

- Worst ingest p95 endpoint: `/internal/insights`
- Archive files (sessions/contrib/traffic): 45/19/22
- Memory events: max=0, high=0, oom_kill=0
- Published history: [jarvis2f/netqmon@benchmark-results](https://github.com/jarvis2f/netqmon/blob/benchmark-results/latest.md)

