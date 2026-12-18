## Controller replay performance — `3f29388bb8cd`

- Run: 2026-12-18T11:46:11.490394+00:00 ([workflow run](https://github.com/jarvis2f/netqmon/actions/runs/50287808642))
- Runner: Linux x86_64, 4 vCPU, `GitHub Actions 1000006536`
- Config: sessions=200000, devices=200, flow_batch=128, concurrency=2, idle=120s, memory_limit=2048MiB(enforced=True, method=systemd-run-user-scope+cpu), cpu_quota=200%, hot_session_max=268435456B, classifier=mock-classifierd
- Previous: `952bace11364` (2026-12-18T11:25:56.155933+00:00) ([run](https://github.com/jarvis2f/netqmon/actions/runs/50284831151))
- Config differs from previous: memory_limit_mb: 1280 → 2048

| Metric | Previous | Current | Change |
|---|---:|---:|---:|
| Throughput (sessions/s) | 2473.6 | 2179.2 | -11.9% (worse) |
| Replay elapsed (s) | 80.9 | 91.8 | +13.5% (worse) |
| ACK p95 (ms) | 244.9 | 301.0 | +22.9% (worse) |
| Ingest CPU (% of one core) | 80.69 | 101.61 | +25.9% (worse) |
| Ingest CPU (core-seconds) | 65.19 | 93.41 | +43.3% (worse) |
| Idle CPU (% of one core) | 5.86 | 8.42 | +43.7% (worse) |
| Ingest query p95, worst endpoint (ms) | 227.3 | 286.4 | +26.0% (worse) |
| Ingest query max, worst endpoint (ms) | 2768.0 | 2527.2 | -8.7% (better) |
| Idle query p95, worst endpoint (ms) | 131.7 | 115.5 | -12.3% (better) |
| Memory peak (MiB) | 1279.9 | 1284.4 | +0.4% (worse) |
| Ingest memory sampled max current (MiB) | 1270.0 | 1282.4 | +1.0% (worse) |
| Ingest memory sampled max anon (MiB) | 1148.3 | 1061.6 | -7.5% (better) |
| Idle memory last current (MiB) | 713.0 | 740.0 | +3.8% (worse) |
| Storage total (MiB) | 113.0 | 113.7 | +0.7% (worse) |
| Storage DB (MiB) | 70.7 | 71.4 | +1.0% (worse) |
| Storage traffic archive (MiB) | 42.3 | 42.3 | +0.0% (flat) |
| Maintenance max pause (ms) | 2841.0 | 2825.0 | -0.6% (better) |
| Slow telemetry batches (count) | 2 | 2 | 0.0% (flat) |
| Replay errors + rejected rows | 0 | 0 | 0.0% (flat) |
| Query errors | 0 | 0 | 0.0% (flat) |

### Ingest query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 | Prev max (ms) | Cur max (ms) | Δ max |
|---|---:|---:|---:|---:|---:|---:|
| `/internal/applications?limit=50` | 92.2 | 57.7 | -37.4% (better) | 229.5 | 97.7 | -57.4%, 0.43× (better) |
| `/internal/clients?limit=50` | 75.3 | 61.0 | -19.1% (better) | 230.5 | 184.3 | -20.0% (better) |
| `/internal/flows?limit=20` | 63.1 | 38.4 | -39.2% (better) | 145.1 | 57.0 | -60.7%, 0.39× (better) |
| `/internal/insights` | 227.3 | 286.4 | +26.0% (worse) | 269.7 | 449.9 | +66.8%, 1.67× (worse) |
| `/internal/overview?summary=true` | 56.2 | 38.5 | -31.4% (better) | 2768.0 | 2527.2 | -8.7% (better) |
| `/internal/traffic` | 47.8 | 31.2 | -34.6% (better) | 67.5 | 61.8 | -8.4% (better) |

### Idle query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 |
|---|---:|---:|---:|
| `/internal/applications?limit=50` | 20.1 | 23.8 | +18.5% (worse) |
| `/internal/clients?limit=50` | 26.4 | 37.3 | +41.2% (worse) |
| `/internal/flows?limit=20` | 16.2 | 30.6 | +88.3%, 1.88× (worse) |
| `/internal/insights` | 131.7 | 115.5 | -12.3% (better) |
| `/internal/overview?summary=true` | 4.2 | 5.0 | +21.2% (worse) |
| `/internal/traffic` | 5.3 | 7.1 | +34.5% (worse) |

- Worst ingest p95 endpoint: `/internal/insights`
- Archive files (sessions/contrib/traffic): 45/19/22
- Memory events: max=0, high=0, oom_kill=0
- Published history: [jarvis2f/netqmon@benchmark-results](https://github.com/jarvis2f/netqmon/blob/benchmark-results/latest.md)

