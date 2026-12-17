use std::collections::{BTreeMap, BTreeSet};

use netqmon_protocol::v1::{
    DeviceObservation, Direction, FlowDelta, FlowLifecycle, FlowScope, TelemetryBatch,
};
use netqmon_storage::behavior::{
    BehaviorBudget, BehaviorCompleteness, BehaviorReasonCode as Reason, BehaviorRuleId,
    BehaviorWindow,
    rules::{evaluate_behavior, summarize_ledger},
};
use netqmon_storage::engine::{
    ApplicationId, DeviceId, FlowSessionKey, GatewayId, InternetSlice, IpVersion, TimeWindow,
    TrafficRetention,
};
use netqmon_storage::{FlowAttribution, PersistDisposition};

use super::cache::{AvailabilityState, BehaviorCache};
use super::metrics::BehaviorMetricsSnapshot;
use super::scheduler::{Abort, BehaviorTickEvaluation, BehaviorTickSink};
use super::*;
use crate::CollectorState;

const FROM: i64 = 864_000_000;
const TO: i64 = FROM + 10 * MINUTE;
const GW: &str = "synthetic-gateway";

#[derive(Default)]
struct Sink(Mutex<Vec<BehaviorTickEvaluation>>);

impl BehaviorTickSink for Sink {
    fn generation(&self) -> u64 {
        1
    }
    fn publish(
        &self,
        tick: BehaviorTickEvaluation,
        _: &mut BehaviorMetricsSnapshot,
        check: impl Fn() -> Result<(), Abort>,
    ) -> Result<(), Abort> {
        check()?;
        self.0.lock().unwrap().push(tick);
        Ok(())
    }
}

async fn evaluate(worker: &mut Scheduler, end: i64) -> BehaviorTickEvaluation {
    let sink = Sink::default();
    worker.tick(end, 1, &sink).await;
    sink.0.into_inner().unwrap().pop().unwrap()
}

fn scheduler(config: BehaviorConfig, start: i64) -> Scheduler {
    Scheduler::new(config, start, Arc::default(), CancellationToken::new())
}

fn change(id: u64, minute_ms: i64) -> BehaviorChange {
    BehaviorChange {
        session: FlowSessionKey {
            gateway_id: GatewayId(1),
            ip_version: IpVersion::V4,
            protocol: 6,
            client_ip: "192.0.2.1".parse().unwrap(),
            remote_ip: "198.51.100.1".parse().unwrap(),
            client_port: 5000,
            remote_port: 443,
            direction: Direction::Upload,
            started_at_ms: FROM.unsigned_abs() + id,
        },
        minute_ms,
        before: None,
        after: Some(InternetSlice {
            device_id: DeviceId(id),
            application_id: ApplicationId(1),
            is_unknown: true,
        }),
        upload: 80_000_000,
        download: 0,
    }
}

#[tokio::test]
async fn default_off_spawns_no_runtime_and_enabled_clickhouse_reuses_the_local_worker() {
    let config = BehaviorConfig::default();
    assert!(!config.enabled);
    assert_eq!(config.rule_config.rule_version, "tb-v1");
    for enabled in [false, true] {
        let (cache, runtime) = start(BehaviorConfig {
            enabled,
            ..config.clone()
        });
        let snapshot = cache.snapshot_for_client(None, DeviceId(1));
        if enabled {
            let (_handoff, worker) = runtime.expect("enabled behavior must start a worker");
            assert_eq!(snapshot.availability_state, AvailabilityState::NotReady);
            worker.cancel.cancel();
        } else {
            assert!(runtime.is_none());
            assert_eq!(snapshot.availability_state, AvailabilityState::Disabled);
        }
    }
}

#[tokio::test]
async fn cold_start_requires_ten_whole_minutes_and_excludes_open_bucket() {
    let mut worker = scheduler(BehaviorConfig::default(), FROM + 1);
    worker.window.rotate(TO);
    for minute in 0..=10 {
        worker
            .window
            .apply(&GW.into(), change(1, FROM + minute * MINUTE));
    }
    let first = evaluate(&mut worker, TO).await;
    assert!(
        first
            .current
            .output
            .coverage
            .reason_codes
            .contains(&Reason::NotReady)
    );
    assert!(first.current.output.records.is_empty());
    worker.window.rotate(TO + MINUTE);
    worker.window.apply(&GW.into(), change(1, TO + MINUTE));
    let ready = evaluate(&mut worker, TO + MINUTE).await;
    assert_eq!(
        ready.current.output.coverage.completeness,
        BehaviorCompleteness::Complete
    );
    assert_eq!(
        ready.current.output.records[0].features.upload_bytes,
        800_000_000
    );
    assert_eq!(worker.metrics.ticks_not_ready, 1);
    assert_eq!(worker.metrics.ticks_degraded, 0);
}

#[tokio::test]
async fn round_robin_visits_every_candidate_in_three_ticks() {
    let mut worker = scheduler(BehaviorConfig::default(), FROM);
    worker.window.rotate(TO);
    for id in (0..=80).rev() {
        worker.window.apply(&GW.into(), change(id, TO - MINUTE));
    }
    let all = (1..=80)
        .map(|id| (GatewayId(1), DeviceId(id)))
        .collect::<BTreeSet<_>>();
    let mut visited = BTreeSet::new();
    for index in 0..3 {
        let tick = evaluate(&mut worker, TO + index * MINUTE).await.current;
        let seen: BTreeSet<_> = tick.evaluated.into_iter().collect();
        let skipped: BTreeSet<_> = tick.skipped.into_iter().collect();
        assert_eq!(seen.len(), 32);
        assert_eq!(skipped.len(), 48);
        assert!(seen.is_disjoint(&skipped));
        assert_eq!(&seen | &skipped, all);
        visited.extend(seen);
        assert_eq!(worker.metrics.candidates_total_last, 80);
        assert_eq!(worker.metrics.candidates_evaluated_last, 32);
        assert_eq!(worker.metrics.candidates_skipped_last, 48);
        assert_eq!(worker.metrics.backlog_peak, 48);
    }
    assert_eq!(visited, all);
    eprintln!("rotation {:?}", worker.metrics);
}

fn fixture() -> (CollectorState, Scheduler, mpsc::Receiver<Batch>) {
    let state = CollectorState::new("synthetic");
    state
        .lock()
        .storage
        .save_gateway(GW, "fixture", "test", &[1; 32], FROM.unsigned_abs())
        .unwrap();
    let config = BehaviorConfig {
        enabled: true,
        ..BehaviorConfig::default()
    };
    let (handoff, receiver) = Handoff::channel(&config);
    let worker = Scheduler::new(config, FROM, handoff.loss.clone(), CancellationToken::new());
    state.lock().behavior = Some(handoff);
    (state, worker, receiver)
}

fn flow(
    id: u8,
    peer: u16,
    minute: i64,
    direction: Direction,
    upload: u64,
    download: u64,
) -> FlowDelta {
    let at = (FROM + minute * MINUTE + 1).unsigned_abs();
    let [hi, lo] = peer.to_be_bytes();
    FlowDelta {
        ip_version: 4,
        protocol: 6,
        client_ip: vec![192, 0, 2, id],
        client_port: 5000,
        remote_ip: if hi == 0 {
            vec![198, 51, 100, lo]
        } else {
            vec![203, 0, 113, lo]
        },
        remote_port: 443,
        client_mac: vec![2, 0, 0, 0, 0, id],
        direction: direction.into(),
        scope: FlowScope::Internet.into(),
        lifecycle: FlowLifecycle::Active.into(),
        first_seen_unix_ms: at,
        last_seen_unix_ms: at,
        upload_bytes: upload,
        download_bytes: download,
        packets: 1,
        ..Default::default()
    }
}

fn persist(state: &CollectorState, sequence: u64, flows: Vec<FlowDelta>) -> PersistDisposition {
    let sent_at = flows
        .iter()
        .map(|flow| flow.last_seen_unix_ms)
        .max()
        .unwrap();
    let batch = TelemetryBatch {
        gateway_id: GW.into(),
        boot_id: "synthetic-boot".into(),
        sequence,
        sent_at,
        flows,
        device_observations: (1..=2)
            .map(|id| DeviceObservation {
                mac: vec![2, 0, 0, 0, 0, id],
                ip: vec![192, 0, 2, id],
                last_seen_unix_ms: sent_at,
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    };
    state
        .lock()
        .persist_classified_batch(&batch, &[], &[], sent_at)
        .unwrap()
}

fn reconcile(state: &CollectorState, worker: &Scheduler, bounds: BehaviorWindow) {
    let traffic = state.traffic_queries.as_ref().unwrap().lock().unwrap();
    let mut expected = BTreeMap::new();
    for fact in traffic
        .backend
        .query_window(TimeWindow {
            from_ms: bounds.from_ms(),
            to_ms: bounds.to_ms(),
        })
        .unwrap()
    {
        if fact.scope == FlowScope::Internet && (fact.upload_bytes > 0 || fact.download_bytes > 0) {
            let pair = expected
                .entry((fact.gateway_id, fact.device_id, fact.bucket_start_ms))
                .or_insert((0, 0));
            pair.0 += fact.upload_bytes;
            pair.1 += fact.download_bytes;
        }
    }
    let actual = summarize_ledger(
        bounds,
        worker.window.rows(bounds).map(|(m, k, c)| c.input(m, k)),
    );
    assert!(!actual.counter_overflow);
    assert_eq!(
        actual
            .totals
            .into_iter()
            .map(|(key, t)| (
                (key.gateway_id, key.device_id, key.window_minute_ms),
                (t.upload_bytes, t.download_bytes)
            ))
            .collect::<BTreeMap<_, _>>(),
        expected
    );
    eprintln!(
        "cells={} bytes={:?}",
        expected.len(),
        expected
            .values()
            .fold((0, 0), |(up, down), (u, d)| (up + u, down + d))
    );
}

#[tokio::test]
async fn committed_ledger_and_all_rule_hits_match_after_duplicate_retry() {
    let (state, mut worker, mut receiver) = fixture();
    for m in 0..10 {
        let mut flows = vec![
            flow(1, 0, m, Direction::Download, 0, 321),
            flow(1, 0, m, Direction::Unspecified, 123, 456),
            flow(2, 1, m, Direction::Download, 0, 10_000_000),
            FlowDelta {
                scope: FlowScope::Internal.into(),
                ..flow(2, 2, m, Direction::Upload, 100_000_000, 0)
            },
        ];
        for i in 0..50 {
            let peer = u16::try_from(50 * m + i).unwrap();
            flows.push(flow(1, peer, m, Direction::Upload, 200_000, 0));
        }
        let seq = m.unsigned_abs() + 1;
        assert_eq!(
            persist(&state, seq, flows.clone()),
            PersistDisposition::Accepted
        );
        assert_eq!(persist(&state, seq, flows), PersistDisposition::Duplicate);
        worker
            .ingest(receiver.try_recv().unwrap(), FROM + m * MINUTE)
            .await;
        assert!(receiver.is_empty());
    }
    let result = evaluate(&mut worker, TO).await.current.output;
    reconcile(&state, &worker, result.window);
    let offline = evaluate_behavior(
        result.window,
        result.coverage.clone(),
        BehaviorBudget::default(),
        BehaviorRuleConfig::default(),
        worker
            .window
            .rows(result.window)
            .map(|(m, k, c)| c.input(m, k)),
    );
    let expected_records: Vec<_> = offline
        .records
        .into_iter()
        .filter(|record| match record.group {
            netqmon_storage::behavior::BehaviorGroupKey::Device(_) => true,
            netqmon_storage::behavior::BehaviorGroupKey::Port(_) => {
                netqmon_storage::behavior::rules::is_port_candidate_for_multi_peer(
                    record.features.upload_bytes,
                    &BehaviorRuleConfig::default(),
                )
            }
        })
        .collect();
    assert_eq!(result.records, expected_records);
    let hits: Vec<_> = result
        .records
        .iter()
        .flat_map(|record| record.rules.iter())
        .filter_map(|(rule, hit)| hit.hit.then_some(*rule))
        .collect();
    assert_eq!(hits.len(), 3);
    assert_eq!(
        hits.into_iter().collect::<BTreeSet<_>>(),
        BTreeSet::from([
            BehaviorRuleId::MultiPeerUpload,
            BehaviorRuleId::SustainedUpload,
            BehaviorRuleId::SustainedDownload
        ])
    );
    assert!(
        result
            .records
            .iter()
            .any(|r| r.features.unique_sessions == 520 && r.features.bidirectional_peers == 1)
    );
    eprintln!("ledger {:?}", worker.metrics);
}

#[tokio::test]
async fn hot_and_cooled_evidence_and_scope_moves_replace_late_windows_once() {
    let (state, mut worker, mut receiver) = fixture();
    let original = flow(1, 1, 8, Direction::Upload, 80_000_000, 9);
    let hot = FlowDelta {
        last_seen_unix_ms: original.last_seen_unix_ms + MINUTE.unsigned_abs(),
        upload_bytes: 100,
        download_bytes: 1,
        ..original.clone()
    };
    persist(&state, 1, vec![original.clone(), hot]);
    worker.ingest(receiver.try_recv().unwrap(), TO).await;
    state
        .traffic_queries
        .as_ref()
        .unwrap()
        .lock()
        .unwrap()
        .backend
        .maintain_traffic(
            TO.unsigned_abs(),
            TrafficRetention {
                minute_days: 1,
                hour_days: 2,
                day_days: 3,
            },
        )
        .unwrap();
    let hot_count = state
        .traffic_queries
        .as_ref()
        .unwrap()
        .lock()
        .unwrap()
        .backend
        .session_memory_stats()
        .unwrap()
        .3;
    assert_eq!(hot_count, 1);
    let initial = evaluate(&mut worker, TO).await;
    assert_eq!(
        initial.current.output.records[0].features.unknown_bytes,
        80_000_110
    );
    for _ in 0..2 {
        state
            .lock()
            .reclassify_sample_in_all_directions(
                GW,
                &original,
                &FlowAttribution {
                    application_id: "fixture-app".into(),
                    application_confidence: 1.0,
                    ..Default::default()
                },
            )
            .unwrap();
    }
    worker
        .ingest(receiver.try_recv().unwrap(), TO + MINUTE)
        .await;
    assert!(receiver.is_empty());
    let known = evaluate(&mut worker, TO + MINUTE).await;
    assert_eq!(known.late.len(), 1);
    for result in [&known.current, &known.late[0]] {
        assert_eq!(result.output.records[0].features.unknown_bytes, 0);
        reconcile(&state, &worker, result.output.window);
    }
    for (seq, scope) in [(2, FlowScope::Internal), (3, FlowScope::Internet)] {
        let moved = FlowDelta {
            scope: scope.into(),
            upload_bytes: 0,
            download_bytes: 0,
            packets: 0,
            ..original.clone()
        };
        persist(&state, seq, vec![moved]);
        worker
            .ingest(receiver.try_recv().unwrap(), TO + 2 * MINUTE)
            .await;
        reconcile(&state, &worker, initial.current.output.window);
    }
    let replaced = evaluate(&mut worker, TO + 2 * MINUTE).await;
    assert_eq!(replaced.late.len(), 2);
    assert_eq!(replaced.late[0].output.window.to_ms(), TO);
    assert_eq!(replaced.late[1].output.window.to_ms(), TO + MINUTE);
    assert_eq!(
        replaced.current.output.records[0].features.upload_bytes,
        80_000_100
    );
}

#[tokio::test]
async fn backpressure_and_closed_channel_preserve_commits_and_signal_loss() {
    let (state, mut worker, receiver) = fixture();
    let total_before_close = QUEUE_DEPTH as u64 + 1;
    for seq in 1..=total_before_close {
        assert_eq!(
            persist(
                &state,
                seq,
                vec![flow(1, 1, 9, Direction::Upload, 80_000_000, 1)]
            ),
            PersistDisposition::Accepted
        );
    }
    assert_eq!(receiver.len(), QUEUE_DEPTH);
    drop(receiver);
    persist(
        &state,
        total_before_close + 1,
        vec![flow(1, 1, 9, Direction::Upload, 80_000_000, 1)],
    );
    let tick = evaluate(&mut worker, TO).await;
    assert_eq!(
        tick.current.output.coverage.reason_codes,
        BTreeSet::from([Reason::DroppedContributions])
    );
    assert!(tick.current.output.records.is_empty());
    assert_eq!(worker.metrics.handoff_dropped_batches, 2);
    assert_eq!(worker.metrics.handoff_dropped_events, 2);
    let actual = state
        .traffic_queries
        .as_ref()
        .unwrap()
        .lock()
        .unwrap()
        .backend
        .query_window(TimeWindow {
            from_ms: FROM,
            to_ms: TO,
        })
        .unwrap();
    assert_eq!(
        actual.iter().map(|row| row.upload_bytes).sum::<u64>(),
        (total_before_close + 1) * 80_000_000
    );
    assert!(
        evaluate(&mut worker, TO + 10 * MINUTE)
            .await
            .current
            .output
            .coverage
            .reason_codes
            .is_empty()
    );
}

#[tokio::test]
async fn memory_overflow_and_missing_legs_degrade_overlapping_minutes_only() {
    for reason in [
        Reason::BudgetMemoryExceeded,
        Reason::CounterOverflow,
        Reason::DroppedContributions,
    ] {
        let mut worker = scheduler(
            BehaviorConfig {
                max_memory_bytes: if reason == Reason::BudgetMemoryExceeded {
                    32 * 1024
                } else {
                    MEMORY_LIMIT
                },
                ..BehaviorConfig::default()
            },
            FROM,
        );
        worker.window.rotate(TO);
        let mut event = change(1, TO - MINUTE);
        match reason {
            Reason::BudgetMemoryExceeded => {
                for i in 1..=100 {
                    worker.window.apply(&GW.into(), change(i, TO - MINUTE));
                }
                assert!(worker.window.bytes <= 32 * 1024);
            }
            Reason::CounterOverflow => {
                worker.window.apply(&GW.into(), event);
                event.upload = u64::MAX;
                worker.window.apply(&GW.into(), event);
            }
            _ => {
                event.before = event.after.take();
                worker.window.apply(&GW.into(), event);
            }
        }
        for end in [TO, TO + 9 * MINUTE] {
            let tick = evaluate(&mut worker, end).await;
            assert_eq!(
                tick.current.output.coverage.completeness,
                BehaviorCompleteness::Partial
            );
            assert_eq!(
                tick.current.output.coverage.reason_codes,
                BTreeSet::from([reason])
            );
            assert!(tick.current.output.records.is_empty());
        }
        assert_eq!(worker.metrics.ticks_degraded, 2);
        assert_eq!(
            worker.metrics.budget_hits,
            if reason == Reason::BudgetMemoryExceeded {
                2
            } else {
                0
            }
        );
        assert_eq!(
            evaluate(&mut worker, TO + 10 * MINUTE)
                .await
                .current
                .output
                .coverage
                .completeness,
            BehaviorCompleteness::Complete
        );
        worker.window.rotate(TO + 12 * MINUTE);
        assert_eq!(worker.window.bytes, 0);
    }
}

#[tokio::test]
async fn cancellation_deadline_and_changed_generation_publish_nothing() {
    let token = CancellationToken::new();
    let sink = Sink::default();
    let mut worker = Scheduler::new(
        BehaviorConfig::default(),
        FROM,
        Arc::default(),
        token.clone(),
    );
    worker.window.rotate(TO);
    worker.window.apply(&GW.into(), change(1, TO - MINUTE));
    // Poll the tick to its first in-loop cooperative checkpoint.
    tokio::join!(biased; worker.tick(TO, 1, &sink), async {token.cancel()});
    assert_eq!(worker.metrics.ticks_cancelled, 1);
    let mut expired = scheduler(
        BehaviorConfig {
            tick_deadline: Duration::from_millis(10),
            ..BehaviorConfig::default()
        },
        FROM,
    );
    expired.window.rotate(TO);
    expired.window.apply(&GW.into(), change(1, TO - MINUTE));
    {
        let tick = expired.tick(TO, 1, &sink);
        tokio::pin!(tick);
        assert!(futures_util::poll!(&mut tick).is_pending());
        tokio::time::sleep(Duration::from_millis(15)).await;
        tick.await;
    }
    assert_eq!(expired.metrics.ticks_timed_out, 1);
    let mut stale = scheduler(BehaviorConfig::default(), FROM);
    stale.tick(TO, 0, &sink).await;
    assert_eq!(stale.metrics.ticks_cancelled, 1);
    assert!(sink.0.lock().unwrap().is_empty());
    let (_producer, idle) = start(BehaviorConfig {
        enabled: true,
        ..BehaviorConfig::default()
    })
    .1
    .unwrap();
    tokio::task::yield_now().await;
    idle.cancel.cancel();
    tokio::time::timeout(Duration::from_secs(1), idle.task)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn real_store_mutex_held_through_complete_rule_evaluation() {
    let (state, mut worker, mut receiver) = fixture();
    persist(
        &state,
        1,
        vec![flow(1, 1, 9, Direction::Upload, 80_000_000, 1)],
    );
    worker.ingest(receiver.try_recv().unwrap(), TO).await;
    let store = state.traffic_queries.unwrap();
    let (held, ready) = std::sync::mpsc::channel();
    let (release, wait) = std::sync::mpsc::channel();
    let holder = std::thread::spawn(move || {
        let _guard = store.lock().unwrap();
        held.send(()).unwrap();
        wait.recv_timeout(Duration::from_secs(2)).unwrap();
    });
    ready.recv().unwrap();
    let tick = evaluate(&mut worker, TO).await;
    release.send(()).unwrap();
    holder.join().unwrap();
    assert_eq!(tick.current.output.records.len(), 2);
    assert_eq!(worker.metrics.store_lock_hold_us, 0);
    assert_eq!(worker.metrics.cold_rows_decoded, 0);
    eprintln!("lock isolation {:?}", worker.metrics);
}

#[tokio::test]
async fn failed_outer_commit_and_metadata_retry_cannot_leak_or_replay_a_delta() {
    let (state, mut worker, receiver) = fixture();
    let delta = flow(1, 1, 9, Direction::Upload, 80_000_000, 0);
    let batch = TelemetryBatch {
        gateway_id: GW.into(),
        boot_id: "synthetic-boot".into(),
        sequence: 1,
        sent_at: delta.last_seen_unix_ms,
        flows: vec![delta.clone()],
        ..Default::default()
    };
    // Simulate a failing control-plane transaction after the journal commit.
    let failed = write(
        state.lock().behavior.as_ref(),
        state.traffic_queries.as_ref().unwrap(),
        GW,
        |backend| {
            assert_eq!(
                backend
                    .append_agent_batch(&batch, &[], batch.sent_at)
                    .unwrap(),
                PersistDisposition::Accepted
            );
            Err::<(), _>("metadata")
        },
    );
    assert!(failed.is_err());
    assert!(receiver.is_empty());
    assert_eq!(
        persist(&state, 1, vec![delta]),
        PersistDisposition::Accepted
    );
    assert!(receiver.is_empty());
    let tick = evaluate(&mut worker, TO).await;
    assert_eq!(
        tick.current.output.coverage.reason_codes,
        BTreeSet::from([Reason::DroppedContributions])
    );
    assert_eq!(worker.metrics.handoff_dropped_events, 1);
}

#[tokio::test]
async fn configurable_memory_limit_scales_window_budget_up_to_hard_cap() {
    let default_worker = scheduler(BehaviorConfig::default(), FROM);
    let expanded_worker = scheduler(
        BehaviorConfig {
            max_memory_bytes: 64 * 1024 * 1024,
            ..BehaviorConfig::default()
        },
        FROM,
    );
    assert!(expanded_worker.window.limit > default_worker.window.limit * 4);

    let (cache, runtime) = start(BehaviorConfig {
        enabled: true,
        max_memory_bytes: MAX_MEMORY_LIMIT * 4,
        ..BehaviorConfig::default()
    });
    let (handoff, worker) = runtime.expect("enabled behavior must start a worker");
    let capped_config = BehaviorConfig {
        max_memory_bytes: MAX_MEMORY_LIMIT,
        ..BehaviorConfig::default()
    };
    assert_eq!(handoff.limit(), capped_config.event_limit());
    assert_eq!(
        cache
            .snapshot_for_client(None, DeviceId(1))
            .availability_state,
        AvailabilityState::NotReady
    );
    worker.cancel.cancel();
}

#[tokio::test]
async fn attribution_reclassifications_reuse_slot_budget_without_false_overflow() {
    let mut worker = scheduler(
        BehaviorConfig {
            max_memory_bytes: 64 * 1024,
            ..BehaviorConfig::default()
        },
        FROM,
    );
    worker.window.rotate(TO);
    let gw: Arc<str> = GW.into();
    let max_rows = (worker.window.limit / window::ROW_BYTES).max(1);
    assert!(max_rows >= 4, "64 KiB budget should hold several rows");
    for i in 1..=max_rows {
        let mut initial = change(i, TO - MINUTE);
        initial.after = Some(InternetSlice {
            device_id: DeviceId(1),
            application_id: ApplicationId(1),
            is_unknown: true,
        });
        initial.upload = 1_024;
        worker.window.apply(&gw, initial);
    }
    let charged_at_capacity = worker.window.bytes;
    // Re-attribute every tracked row multiple times at full window capacity:
    // total insertions exceed window.limit by 5x without expanding live rows.
    for round in 0..5u64 {
        for i in 1..=max_rows {
            let mut update = change(i, TO - MINUTE);
            update.before = Some(InternetSlice {
                device_id: DeviceId(1),
                application_id: ApplicationId(1 + round),
                is_unknown: round == 0,
            });
            update.after = Some(InternetSlice {
                device_id: DeviceId(1),
                application_id: ApplicationId(2 + round),
                is_unknown: false,
            });
            update.upload = 1_024;
            worker.window.apply(&gw, update);
        }
    }
    assert_eq!(worker.window.bytes, charged_at_capacity);
    let window = BehaviorWindow::new(FROM, TO).unwrap();
    let window_coverage = worker.window.coverage(window);
    assert_eq!(window_coverage.completeness, BehaviorCompleteness::Complete);
    assert!(window_coverage.reason_codes.is_empty());

    // With headroom left for evaluator scratch, full tick evaluation also succeeds
    // even after re-attributing far more events than window.limit would allow without reuse.
    let mut eval_worker = scheduler(
        BehaviorConfig {
            max_memory_bytes: 128 * 1024,
            ..BehaviorConfig::default()
        },
        FROM,
    );
    eval_worker.window.rotate(TO);
    let half_rows = ((eval_worker.window.limit / 2) / window::ROW_BYTES).max(4);
    for i in 1..=half_rows {
        let mut initial = change(i, TO - MINUTE);
        initial.after = Some(InternetSlice {
            device_id: DeviceId(1),
            application_id: ApplicationId(1),
            is_unknown: true,
        });
        initial.upload = 1_024;
        eval_worker.window.apply(&gw, initial);
    }
    for round in 0..6u64 {
        for i in 1..=half_rows {
            let mut update = change(i, TO - MINUTE);
            update.before = Some(InternetSlice {
                device_id: DeviceId(1),
                application_id: ApplicationId(1 + round),
                is_unknown: round == 0,
            });
            update.after = Some(InternetSlice {
                device_id: DeviceId(1),
                application_id: ApplicationId(2 + round),
                is_unknown: false,
            });
            update.upload = 1_024;
            eval_worker.window.apply(&gw, update);
        }
    }
    let tick = evaluate(&mut eval_worker, TO).await;
    assert_eq!(
        tick.current.output.coverage.completeness,
        BehaviorCompleteness::Complete
    );
    assert!(tick.current.output.coverage.reason_codes.is_empty());
}

#[tokio::test]
async fn busy_gateway_ten_minute_window_completes_within_default_budget() {
    let mut worker = scheduler(BehaviorConfig::default(), FROM);
    worker.window.rotate(TO);
    let gw: Arc<str> = GW.into();
    // Simulate ~1,200 unique sessions/minute across a full 10-minute window plus
    // classification updates on half of them (~18,000 change events total).
    for minute in 0..10 {
        let minute_ms = FROM + minute * MINUTE;
        for session_idx in 0..1_200u64 {
            let id = (minute as u64) * 10_000 + session_idx + 1;
            let mut initial = change(id, minute_ms);
            initial.after = Some(InternetSlice {
                device_id: DeviceId((session_idx % 64) + 1),
                application_id: ApplicationId(0),
                is_unknown: true,
            });
            initial.upload = 4_096;
            initial.download = 16_384;
            worker.window.apply(&gw, initial);
            if session_idx % 2 == 0 {
                let mut reclass = initial;
                reclass.before = initial.after;
                reclass.after = Some(InternetSlice {
                    device_id: DeviceId((session_idx % 64) + 1),
                    application_id: ApplicationId(42),
                    is_unknown: false,
                });
                worker.window.apply(&gw, reclass);
            }
        }
    }
    assert!(worker.window.bytes <= worker.window.limit);
    let cache = BehaviorCache::new(&BehaviorConfig::default());
    let handle = cache.handle();
    worker.tick(TO, 1, &cache).await;
    let summary = handle.snapshot_summary();
    assert_eq!(summary.availability_state, AvailabilityState::Ready);
    assert_eq!(
        summary.coverage.as_ref().unwrap().completeness,
        BehaviorCompleteness::Complete
    );
    assert!(summary.coverage.as_ref().unwrap().reason_codes.is_empty());
}

#[tokio::test]
async fn ephemeral_client_ports_do_not_exhaust_group_budget() {
    let mut worker = scheduler(BehaviorConfig::default(), FROM);
    worker.window.rotate(TO);
    let gw: Arc<str> = GW.into();

    // Device 1: SustainedDownload across 1,500 distinct ephemeral client ports
    // (exceeding BehaviorBudget::default().max_groups = 1,024) with zero upload.
    for minute in 0..10_i64 {
        let minute_ms = FROM + minute * MINUTE;
        for idx in 0..150_u16 {
            let mut ev = change(1, minute_ms);
            ev.session.client_port = 10_000 + (minute as u16) * 150 + idx;
            ev.session.started_at_ms = minute_ms.unsigned_abs() + u64::from(idx);
            ev.session.direction = Direction::Download;
            ev.upload = 0;
            ev.download = 60_000;
            worker.window.apply(&gw, ev);
        }
    }

    // Device 2: MultiPeerUpload on one listening port (51413) across 500 peers
    // alongside 1,500 noisy ephemeral ports uploading 1 KiB each.
    for minute in 0..10_i64 {
        let minute_ms = FROM + minute * MINUTE;
        for peer in 0..50_u16 {
            let peer_id = (minute as u16) * 50 + peer;
            let [hi, lo] = peer_id.to_be_bytes();
            let mut ev = change(2, minute_ms);
            ev.session.client_ip = "192.0.2.2".parse().unwrap();
            ev.session.client_port = 51_413;
            ev.session.remote_ip = if hi == 0 {
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, lo))
            } else {
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, lo))
            };
            ev.session.started_at_ms = minute_ms.unsigned_abs() + u64::from(peer);
            ev.upload = 200_000;
            ev.download = 0;
            worker.window.apply(&gw, ev);
        }
        for idx in 0..150_u16 {
            let mut noise = change(2, minute_ms);
            noise.session.client_ip = "192.0.2.2".parse().unwrap();
            noise.session.client_port = 20_000 + (minute as u16) * 150 + idx;
            noise.session.started_at_ms = minute_ms.unsigned_abs() + 1_000 + u64::from(idx);
            noise.upload = 1_024;
            noise.download = 0;
            worker.window.apply(&gw, noise);
        }
    }

    let output = evaluate(&mut worker, TO).await.current.output;
    assert_eq!(output.coverage.completeness, BehaviorCompleteness::Complete);
    assert!(output.coverage.reason_codes.is_empty());
    // Only 2 device groups + 1 eligible listening port group (3 total, not 3,003).
    assert_eq!(output.groups_tracked, 3);
    assert!(output.records.iter().any(|r| {
        matches!(
            r.group,
            netqmon_storage::behavior::BehaviorGroupKey::Device(d) if d.device_id == DeviceId(1)
        ) && r.rules[&BehaviorRuleId::SustainedDownload].hit
    }));
    assert!(output.records.iter().any(|r| {
        matches!(
            r.group,
            netqmon_storage::behavior::BehaviorGroupKey::Port(p)
                if p.device_id == DeviceId(2) && p.client_port == 51_413
        ) && r.rules[&BehaviorRuleId::MultiPeerUpload].hit
    }));
}

#[tokio::test]
async fn one_minute_forward_clock_skew_buffers_without_poisoning_ring() {
    let mut worker = scheduler(BehaviorConfig::default(), FROM);
    let gw: Arc<str> = GW.into();
    // Advance collector to TO - MINUTE (open minute = TO - MINUTE).
    worker.window.rotate(TO - MINUTE);
    for minute in 0..9_i64 {
        let mut ev = change(1, FROM + minute * MINUTE);
        ev.upload = 10_000_000;
        worker.window.apply(&gw, ev);
    }
    // Agent clock is slightly ahead and emits an event for `TO` (= open_ms + MINUTE).
    let mut skewed = change(1, TO);
    skewed.upload = 10_000_000;
    worker.window.apply(&gw, skewed);

    // The previous closed window is NOT poisoned by the 1-minute forward skew.
    worker.window.rotate(TO);
    let mut minute9 = change(1, TO - MINUTE);
    minute9.upload = 10_000_000;
    worker.window.apply(&gw, minute9);
    let first = evaluate(&mut worker, TO).await.current.output;
    assert_eq!(first.coverage.completeness, BehaviorCompleteness::Complete);
    assert!(first.coverage.reason_codes.is_empty());
    assert_eq!(first.records[0].features.upload_bytes, 100_000_000);

    // Rotating to TO + MINUTE promotes the buffered `TO` bucket intact.
    worker.window.rotate(TO + MINUTE);
    let second = evaluate(&mut worker, TO + MINUTE).await.current.output;
    assert_eq!(second.coverage.completeness, BehaviorCompleteness::Complete);
    assert!(second.coverage.reason_codes.is_empty());
    assert_eq!(second.records[0].features.upload_bytes, 100_000_000);

    // Events >= 2 minutes in the future still fail closed with DroppedContributions.
    worker.window.apply(&gw, change(1, TO + 3 * MINUTE));
    let degraded = evaluate(&mut worker, TO + MINUTE).await.current.output;
    assert_eq!(
        degraded.coverage.completeness,
        BehaviorCompleteness::Partial
    );
    assert!(
        degraded
            .coverage
            .reason_codes
            .contains(&Reason::DroppedContributions)
    );

    // Backwards clock jump clears buffered future skew without leaking byte accounting.
    let mut backwards = scheduler(BehaviorConfig::default(), FROM);
    backwards.window.rotate(TO);
    backwards.window.apply(&gw, change(1, TO + MINUTE));
    assert!(backwards.window.bytes > 0);
    backwards.window.rotate(FROM);
    assert_eq!(backwards.window.bytes, 0);
}

#[tokio::test]
async fn scaled_memory_config_scales_evaluator_budget_and_exposes_metrics() {
    let config = BehaviorConfig {
        max_memory_bytes: 64 * 1024 * 1024,
        tick_deadline: Duration::from_secs(5),
        ..BehaviorConfig::default()
    };
    let mut worker = scheduler(config.clone(), FROM);
    worker.window.rotate(TO);
    let gw: Arc<str> = GW.into();
    // 52,000 rows exceed the default 50,000-row evaluator cap, but fit cleanly
    // when max_memory_bytes is configured to 64 MiB (4x scale = 200,000 rows).
    for minute in 0..10_i64 {
        let minute_ms = FROM + minute * MINUTE;
        for idx in 0..5_200_u64 {
            let mut ev = change(1, minute_ms);
            ev.session.client_port = u16::try_from(10_000 + (idx % 40_000)).unwrap();
            ev.session.started_at_ms = minute_ms.unsigned_abs() + idx;
            ev.upload = 0;
            ev.download = 2_000;
            worker.window.apply(&gw, ev);
        }
    }
    let cache = BehaviorCache::new(&config);
    let handle = cache.handle();
    worker.tick(TO, 1, &cache).await;
    let summary = handle.snapshot_summary();
    assert_eq!(summary.availability_state, AvailabilityState::Ready);
    assert_eq!(
        summary.coverage.as_ref().unwrap().completeness,
        BehaviorCompleteness::Complete
    );
    assert!(summary.coverage.as_ref().unwrap().reason_codes.is_empty());
    let metrics = handle
        .metrics_snapshot()
        .expect("published tick must populate metrics snapshot");
    assert_eq!(metrics.ticks_completed, 1);
    assert_eq!(metrics.window_memory_limit_bytes, worker.window.limit);
    assert!(metrics.window_memory_bytes > 0);
}

#[test]
fn rule_config_from_version_selects_tb_v2_by_default_and_honors_tb_v1() {
    use netqmon_storage::behavior::rules::{
        BehaviorRuleConfig, DEFAULT_RULE_VERSION, TB_V2_RULE_VERSION,
    };

    let default_live = super::rule_config_from_version(None);
    assert_eq!(default_live, BehaviorRuleConfig::tb_v2());
    assert_eq!(default_live.rule_version, TB_V2_RULE_VERSION);

    assert_eq!(
        super::rule_config_from_version(Some("")),
        BehaviorRuleConfig::tb_v2()
    );
    assert_eq!(
        super::rule_config_from_version(Some("tb-v2")),
        BehaviorRuleConfig::tb_v2()
    );
    let legacy = super::rule_config_from_version(Some("tb-v1"));
    assert_eq!(legacy, BehaviorRuleConfig::default());
    assert_eq!(legacy.rule_version, DEFAULT_RULE_VERSION);
    assert!(!legacy.enable_sustained_bidirectional);
    assert!(!legacy.enable_device_multi_peer_upload);

    // Unknown versions safely fall back to tb-v2.
    assert_eq!(
        super::rule_config_from_version(Some("tb-v99")),
        BehaviorRuleConfig::tb_v2()
    );
}

#[tokio::test]
async fn tb_v2_scheduler_detects_bidirectional_and_cross_port_multi_peer_without_group_overflow() {
    let config = BehaviorConfig {
        rule_config: netqmon_storage::behavior::rules::BehaviorRuleConfig::tb_v2(),
        ..BehaviorConfig::default()
    };
    let mut worker = scheduler(config.clone(), FROM);
    worker.window.rotate(TO);
    let gw: Arc<str> = GW.into();

    // Device 1: Sustained bidirectional (60 MB up + 60 MB down over 8 minutes -> 50% each).
    for minute in 0..8_i64 {
        let minute_ms = FROM + minute * MINUTE;
        let mut ev = change(1, minute_ms);
        ev.upload = 7_500_000;
        ev.download = 7_500_000;
        worker.window.apply(&gw, ev);
    }

    // Device 2: Cross-port multi-peer uploader (220 remote IPs across 220 distinct ephemeral
    // local ports, ~340 KiB each = ~74.8 MiB upload across 6 minutes, 10 MiB download).
    for idx in 0..220_u16 {
        let minute_ms = FROM + i64::from(idx % 6) * MINUTE;
        let mut ev = change(2, minute_ms);
        ev.session.client_ip = "192.0.2.2".parse().unwrap();
        ev.session.client_port = 30_000 + idx;
        ev.session.remote_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(
            198,
            51,
            100,
            u8::try_from(idx % 250 + 1).unwrap(),
        ));
        ev.session.started_at_ms = minute_ms.unsigned_abs() + u64::from(idx);
        ev.upload = 340_000;
        ev.download = if idx == 0 { 10_000_000 } else { 0 };
        worker.window.apply(&gw, ev);
    }

    let output = evaluate(&mut worker, TO).await.current.output;
    assert_eq!(output.coverage.completeness, BehaviorCompleteness::Complete);
    assert!(output.coverage.reason_codes.is_empty());
    // Only the 2 device groups should be tracked (no ephemeral port explosion).
    assert_eq!(output.groups_tracked, 2);

    let dev1 = output
        .records
        .iter()
        .find(|r| {
            matches!(
                r.group,
                netqmon_storage::behavior::BehaviorGroupKey::Device(d) if d.device_id == DeviceId(1)
            )
        })
        .expect("device 1 evaluated");
    assert!(dev1.rules[&BehaviorRuleId::SustainedBidirectional].hit);
    assert!(!dev1.rules[&BehaviorRuleId::SustainedUpload].hit);
    assert!(!dev1.rules[&BehaviorRuleId::SustainedDownload].hit);

    let dev2 = output
        .records
        .iter()
        .find(|r| {
            matches!(
                r.group,
                netqmon_storage::behavior::BehaviorGroupKey::Device(d) if d.device_id == DeviceId(2)
            )
        })
        .expect("device 2 evaluated");
    assert!(dev2.rules[&BehaviorRuleId::DeviceMultiPeerUpload].hit);
}

mod clickhouse_parity;
mod lifecycle;
