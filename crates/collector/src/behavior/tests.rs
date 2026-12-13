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

#[test]
fn default_off_and_clickhouse_do_not_even_need_a_runtime() {
    let config = BehaviorConfig::default();
    assert!(!config.enabled);
    assert_eq!(config.rule_config.rule_version, "tb-v1");
    for (backend, enabled, expected) in [
        (
            StorageBackendMode::Local,
            false,
            AvailabilityState::Disabled,
        ),
        (
            StorageBackendMode::ClickHouse,
            true,
            AvailabilityState::UnsupportedBackend,
        ),
        (
            StorageBackendMode::ClickHouse,
            false,
            AvailabilityState::UnsupportedBackend,
        ),
    ] {
        let (cache, runtime) = start(
            backend,
            BehaviorConfig {
                enabled,
                ..config.clone()
            },
        );
        assert!(runtime.is_none());
        assert_eq!(
            cache
                .snapshot_for_client(None, DeviceId(1))
                .availability_state,
            expected
        );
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
    assert_eq!(result.records, offline.records);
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
    for seq in 1..=5 {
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
        6,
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
        480_000_000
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
    let (_producer, idle) = start(
        StorageBackendMode::Local,
        BehaviorConfig {
            enabled: true,
            ..BehaviorConfig::default()
        },
    )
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

mod lifecycle;
