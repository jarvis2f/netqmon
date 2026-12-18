## Controller replay performance — `da94a3450111`

- Run: 2026-12-18T11:10:52.364750+00:00 ([workflow run](https://github.com/jarvis2f/netqmon/actions/runs/50282346167))
- Runner: Linux x86_64, 4 vCPU, `GitHub Actions 1000006529`
- Config: sessions=200000, devices=200, flow_batch=128, concurrency=2, idle=120s, memory_limit=1024MiB(enforced=True, method=systemd-run-user-scope+cpu), cpu_quota=200%, hot_session_max=268435456B, classifier=mock-classifierd
- Previous: none published yet — this run establishes the baseline.

| Metric | Previous | Current | Change |
|---|---:|---:|---:|
| Throughput (sessions/s) | — | 1778.7 | — |
| Replay elapsed (s) | — | 112.4 | — |
| ACK p95 (ms) | — | 329.7 | — |
| Ingest CPU (% of one core) | — | 60.67 | — |
| Ingest CPU (core-seconds) | — | 68.36 | — |
| Idle CPU (% of one core) | — | 96.62 | — |
| Ingest query p95, worst endpoint (ms) | — | 240.3 | — |
| Ingest query max, worst endpoint (ms) | — | 1646.2 | — |
| Idle query p95, worst endpoint (ms) | — | 26.7 | — |
| Memory peak (MiB) | — | 1024.0 | — |
| Ingest memory sampled max current (MiB) | — | 1013.9 | — |
| Ingest memory sampled max anon (MiB) | — | 921.6 | — |
| Idle memory last current (MiB) | — | 678.0 | — |
| Storage total (MiB) | — | 108.0 | — |
| Storage DB (MiB) | — | 65.7 | — |
| Storage traffic archive (MiB) | — | 42.3 | — |
| Maintenance max pause (ms) | — | 1696.0 | — |
| Slow telemetry batches (count) | — | 0 | — |
| Replay errors + rejected rows | — | 0 | — |
| Query errors | — | 0 | — |

### Ingest query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 | Prev max (ms) | Cur max (ms) | Δ max |
|---|---:|---:|---:|---:|---:|---:|
| `/internal/applications?limit=50` | — | 145.0 | — | — | 428.5 | — |
| `/internal/clients?limit=50` | — | 187.0 | — | — | 622.8 | — |
| `/internal/flows?limit=20` | — | 153.5 | — | — | 459.6 | — |
| `/internal/insights` | — | 240.3 | — | — | 1646.2 | — |
| `/internal/overview?summary=true` | — | 156.1 | — | — | 549.1 | — |
| `/internal/traffic` | — | 74.5 | — | — | 488.1 | — |

### Idle query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 |
|---|---:|---:|---:|
| `/internal/applications?limit=50` | — | 6.1 | — |
| `/internal/clients?limit=50` | — | 26.7 | — |
| `/internal/flows?limit=20` | — | 8.7 | — |
| `/internal/insights` | — | 0.9 | — |
| `/internal/overview?summary=true` | — | 1.5 | — |
| `/internal/traffic` | — | 4.8 | — |

- Worst ingest p95 endpoint: `/internal/insights`
- Archive files (sessions/contrib/traffic): 45/19/22
- Memory events: max=29, high=0, oom_kill=0
- Published history: [jarvis2f/netqmon@benchmark-results](https://github.com/jarvis2f/netqmon/blob/benchmark-results/latest.md)

