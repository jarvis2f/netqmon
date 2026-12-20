## Controller replay performance — `d9c28d79eed5`

- Run: 2026-12-20T09:49:08.989003+00:00 ([workflow run](https://github.com/jarvis2f/netqmon/actions/runs/50609246033))
- Runner: Linux x86_64, 4 vCPU, `GitHub Actions 1000006619`
- Config: sessions=200000, devices=200, flow_batch=128, concurrency=2, idle=120s, memory_limit=2048MiB(enforced=True, method=systemd-run-user-scope+cpu), cpu_quota=200%, hot_session_max=268435456B, classifier=mock-classifierd
- Previous: `fa1d8b9c2229` (2026-12-19T14:41:07.933238+00:00) ([run](https://github.com/jarvis2f/netqmon/actions/runs/50499729330))

| Metric | Previous | Current | Change |
|---|---:|---:|---:|
| Throughput (sessions/s) | 2493.3 | 3154.6 | +26.5% (better) |
| Replay elapsed (s) | 80.2 | 63.4 | -21.0% (better) |
| ACK p95 (ms) | 276.9 | 242.6 | -12.4% (better) |
| Ingest CPU (% of one core) | 101.67 | 82.20 | -19.2% (better) |
| Ingest CPU (core-seconds) | 81.55 | 52.08 | -36.1% (better) |
| Idle CPU (% of one core) | 7.39 | 4.29 | -41.9% (better) |
| Ingest query p95, worst endpoint (ms) | 278.1 | 254.6 | -8.5% (better) |
| Ingest query max, worst endpoint (ms) | 3282.8 | 2651.7 | -19.2% (better) |
| Idle query p95, worst endpoint (ms) | 180.9 | 44.8 | -75.3%, 0.25× (better) |
| Memory peak (MiB) | 1368.5 | 1593.1 | +16.4% (worse) |
| Ingest memory sampled max current (MiB) | 1366.5 | 1591.1 | +16.4% (worse) |
| Ingest memory sampled max anon (MiB) | 1150.4 | 1335.3 | +16.1% (worse) |
| Idle memory last current (MiB) | 747.4 | 869.6 | +16.4% (worse) |
| Storage total (MiB) | 111.7 | 109.7 | -1.8% (better) |
| Storage DB (MiB) | 71.5 | 71.0 | -0.7% (better) |
| Storage traffic archive (MiB) | 40.1 | 38.6 | -3.8% (better) |
| Maintenance max pause (ms) | 3268.0 | 2636.0 | -19.3% (better) |
| Slow telemetry batches (count) | 2 | 2 | 0.0% (flat) |
| Replay errors + rejected rows | 0 | 0 | 0.0% (flat) |
| Query errors | 0 | 0 | 0.0% (flat) |

### Ingest query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 | Prev max (ms) | Cur max (ms) | Δ max |
|---|---:|---:|---:|---:|---:|---:|
| `/internal/applications?limit=50` | 36.9 | 113.5 | +207.4%, 3.07× (worse) | 63.9 | 259.3 | +305.9%, 4.06× (worse) |
| `/internal/clients?limit=50` | 45.9 | 69.0 | +50.5%, 1.51× (worse) | 65.6 | 505.1 | +669.5%, 7.70× (worse) |
| `/internal/flows?limit=20` | 22.8 | 84.0 | +268.5%, 3.69× (worse) | 3282.8 | 230.0 | -93.0%, 0.07× (better) |
| `/internal/insights` | 278.1 | 254.6 | -8.5% (better) | 299.7 | 292.3 | -2.5% (better) |
| `/internal/overview?summary=true` | 30.7 | 49.6 | +61.6%, 1.62× (worse) | 59.9 | 2651.7 | +4330.6%, 44.31× (worse) |
| `/internal/traffic` | 17.1 | 60.9 | +256.4%, 3.56× (worse) | 32.3 | 219.1 | +577.6%, 6.78× (worse) |

### Idle query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 |
|---|---:|---:|---:|
| `/internal/applications?limit=50` | 18.0 | 6.7 | -63.0%, 0.37× (better) |
| `/internal/clients?limit=50` | 32.8 | 21.4 | -34.6% (better) |
| `/internal/flows?limit=20` | 23.1 | 13.0 | -43.4% (better) |
| `/internal/insights` | 180.9 | 44.8 | -75.3%, 0.25× (better) |
| `/internal/overview?summary=true` | 4.2 | 3.0 | -29.2% (better) |
| `/internal/traffic` | 6.8 | 4.6 | -32.3% (better) |

- Worst ingest p95 endpoint: `/internal/insights`
- Archive files (sessions/contrib/traffic): 45/11/22
- Memory events: max=0, high=0, oom_kill=0
- Published history: [jarvis2f/netqmon@benchmark-results](https://github.com/jarvis2f/netqmon/blob/benchmark-results/latest.md)

