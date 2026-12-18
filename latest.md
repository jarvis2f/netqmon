## Controller replay performance — `952bace11364`

- Run: 2026-12-18T11:25:56.155933+00:00 ([workflow run](https://github.com/jarvis2f/netqmon/actions/runs/50284831151))
- Runner: Linux x86_64, 4 vCPU, `GitHub Actions 1000006533`
- Config: sessions=200000, devices=200, flow_batch=128, concurrency=2, idle=120s, memory_limit=1280MiB(enforced=True, method=systemd-run-user-scope+cpu), cpu_quota=200%, hot_session_max=268435456B, classifier=mock-classifierd
- Previous: `da94a3450111` (2026-12-18T11:10:52.364750+00:00) ([run](https://github.com/jarvis2f/netqmon/actions/runs/50282346167))

| Metric | Previous | Current | Change |
|---|---:|---:|---:|
| Throughput (sessions/s) | 1778.7 | 2473.6 | +39.1% (better) |
| Replay elapsed (s) | 112.4 | 80.9 | -28.1% (better) |
| ACK p95 (ms) | 329.7 | 244.9 | -25.7% (better) |
| Ingest CPU (% of one core) | 60.67 | 80.69 | +33.0% (worse) |
| Ingest CPU (core-seconds) | 68.36 | 65.19 | -4.6% (better) |
| Idle CPU (% of one core) | 96.62 | 5.86 | -93.9%, 0.06× (better) |
| Ingest query p95, worst endpoint (ms) | 240.3 | 227.3 | -5.4% (better) |
| Ingest query max, worst endpoint (ms) | 1646.2 | 2768.0 | +68.1%, 1.68× (worse) |
| Idle query p95, worst endpoint (ms) | 26.7 | 131.7 | +393.8%, 4.94× (worse) |
| Memory peak (MiB) | 1024.0 | 1279.9 | +25.0% (worse) |
| Ingest memory sampled max current (MiB) | 1013.9 | 1270.0 | +25.3% (worse) |
| Ingest memory sampled max anon (MiB) | 921.6 | 1148.3 | +24.6% (worse) |
| Idle memory last current (MiB) | 678.0 | 713.0 | +5.2% (worse) |
| Storage total (MiB) | 108.0 | 113.0 | +4.6% (worse) |
| Storage DB (MiB) | 65.7 | 70.7 | +7.6% (worse) |
| Storage traffic archive (MiB) | 42.3 | 42.3 | -0.0% (flat) |
| Maintenance max pause (ms) | 1696.0 | 2841.0 | +67.5%, 1.68× (worse) |
| Slow telemetry batches (count) | 0 | 2 | — |
| Replay errors + rejected rows | 0 | 0 | 0.0% (flat) |
| Query errors | 0 | 0 | 0.0% (flat) |

### Ingest query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 | Prev max (ms) | Cur max (ms) | Δ max |
|---|---:|---:|---:|---:|---:|---:|
| `/internal/applications?limit=50` | 145.0 | 92.2 | -36.4% (better) | 428.5 | 229.5 | -46.5% (better) |
| `/internal/clients?limit=50` | 187.0 | 75.3 | -59.7%, 0.40× (better) | 622.8 | 230.5 | -63.0%, 0.37× (better) |
| `/internal/flows?limit=20` | 153.5 | 63.1 | -58.9%, 0.41× (better) | 459.6 | 145.1 | -68.4%, 0.32× (better) |
| `/internal/insights` | 240.3 | 227.3 | -5.4% (better) | 1646.2 | 269.7 | -83.6%, 0.16× (better) |
| `/internal/overview?summary=true` | 156.1 | 56.2 | -64.0%, 0.36× (better) | 549.1 | 2768.0 | +404.1%, 5.04× (worse) |
| `/internal/traffic` | 74.5 | 47.8 | -35.9% (better) | 488.1 | 67.5 | -86.2%, 0.14× (better) |

### Idle query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 |
|---|---:|---:|---:|
| `/internal/applications?limit=50` | 6.1 | 20.1 | +228.3%, 3.28× (worse) |
| `/internal/clients?limit=50` | 26.7 | 26.4 | -0.9% (better) |
| `/internal/flows?limit=20` | 8.7 | 16.2 | +86.9%, 1.87× (worse) |
| `/internal/insights` | 0.9 | 131.7 | +14702.2%, 148.02× (worse) |
| `/internal/overview?summary=true` | 1.5 | 4.2 | +178.5%, 2.79× (worse) |
| `/internal/traffic` | 4.8 | 5.3 | +11.3% (worse) |

- Worst ingest p95 endpoint: `/internal/insights`
- Archive files (sessions/contrib/traffic): 45/19/22
- Memory events: max=15, high=0, oom_kill=0
- Published history: [jarvis2f/netqmon@benchmark-results](https://github.com/jarvis2f/netqmon/blob/benchmark-results/latest.md)

