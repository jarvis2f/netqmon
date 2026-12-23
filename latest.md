## Controller replay performance — `7d4716863b65`

- Run: 2026-12-23T13:24:24.608764+00:00 ([workflow run](https://github.com/jarvis2f/netqmon/actions/runs/51342672462))
- Runner: Linux x86_64, 4 vCPU, `GitHub Actions 1000007106`
- Config: sessions=200000, devices=200, flow_batch=128, concurrency=2, idle=120s, memory_limit=2048MiB(enforced=True, method=systemd-run-user-scope+cpu), cpu_quota=200%, hot_session_max=268435456B, classifier=mock-classifierd
- Previous: `0046ab0753a3` (2026-12-23T13:17:44.862278+00:00) ([run](https://github.com/jarvis2f/netqmon/actions/runs/51341251967))

| Metric | Previous | Current | Change |
|---|---:|---:|---:|
| Throughput (sessions/s) | 2054.2 | 4164.5 | +102.7%, 2.03× (better) |
| Replay elapsed (s) | 97.4 | 48.0 | -50.7%, 0.49× (better) |
| ACK p95 (ms) | 296.2 | 241.0 | -18.6% (better) |
| Ingest CPU (% of one core) | 84.13 | 101.24 | +20.3% (worse) |
| Ingest CPU (core-seconds) | 82.00 | 48.92 | -40.3% (better) |
| Idle CPU (% of one core) | 7.14 | 8.19 | +14.7% (worse) |
| Ingest query p95, worst endpoint (ms) | 250.3 | 279.3 | +11.6% (worse) |
| Ingest query max, worst endpoint (ms) | 2796.6 | 302.6 | -89.2%, 0.11× (better) |
| Idle query p95, worst endpoint (ms) | 85.5 | 62.4 | -27.0% (better) |
| Memory peak (MiB) | 1243.7 | 1622.5 | +30.5% (worse) |
| Ingest memory sampled max current (MiB) | 1241.4 | 1202.7 | -3.1% (better) |
| Ingest memory sampled max anon (MiB) | 1041.5 | 983.2 | -5.6% (better) |
| Idle memory last current (MiB) | 743.6 | 856.5 | +15.2% (worse) |
| Storage total (MiB) | 110.8 | 109.9 | -0.8% (better) |
| Storage DB (MiB) | 70.7 | 71.5 | +1.2% (worse) |
| Storage traffic archive (MiB) | 40.2 | 38.4 | -4.4% (better) |
| Maintenance max pause (ms) | 2799.0 | 3853.0 | +37.7% (worse) |
| Slow telemetry batches (count) | 2 | 0 | -100.0%, 0.00× (better) |
| Replay errors + rejected rows | 0 | 0 | 0.0% (flat) |
| Query errors | 0 | 0 | 0.0% (flat) |

### Ingest query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 | Prev max (ms) | Cur max (ms) | Δ max |
|---|---:|---:|---:|---:|---:|---:|
| `/internal/applications?limit=50` | 81.0 | 52.1 | -35.7% (better) | 112.8 | 88.7 | -21.4% (better) |
| `/internal/clients?limit=50` | 88.5 | 59.8 | -32.4% (better) | 280.4 | 81.5 | -70.9%, 0.29× (better) |
| `/internal/flows?limit=20` | 65.0 | 33.0 | -49.3% (better) | 149.9 | 62.8 | -58.1%, 0.42× (better) |
| `/internal/insights` | 250.3 | 279.3 | +11.6% (worse) | 314.3 | 302.6 | -3.7% (better) |
| `/internal/overview?summary=true` | 67.1 | 23.5 | -64.9%, 0.35× (better) | 196.9 | 50.9 | -74.1%, 0.26× (better) |
| `/internal/traffic` | 71.7 | 47.1 | -34.2% (better) | 2796.6 | 67.6 | -97.6%, 0.02× (better) |

### Idle query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 |
|---|---:|---:|---:|
| `/internal/applications?limit=50` | 26.9 | 25.1 | -6.7% (better) |
| `/internal/clients?limit=50` | 32.2 | 25.2 | -21.7% (better) |
| `/internal/flows?limit=20` | 14.8 | 12.7 | -14.3% (better) |
| `/internal/insights` | 85.5 | 62.4 | -27.0% (better) |
| `/internal/overview?summary=true` | 3.8 | 3.3 | -11.9% (better) |
| `/internal/traffic` | 6.0 | 4.8 | -19.6% (better) |

- Worst ingest p95 endpoint: `/internal/insights`
- Archive files (sessions/contrib/traffic): 43/9/22
- Memory events: max=0, high=0, oom_kill=0
- Published history: [jarvis2f/netqmon@benchmark-results](https://github.com/jarvis2f/netqmon/blob/benchmark-results/latest.md)

