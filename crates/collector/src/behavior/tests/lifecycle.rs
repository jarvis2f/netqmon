use super::*;
use crate::behavior::{
    cache::BehaviorItem,
    scheduler::WindowEvaluation,
    state_machine::{BehaviorLifecycleState::*, SlotOutcome},
};
use netqmon_storage::behavior::{
    BehaviorFeatureSummary, BehaviorGroupKey, BehaviorJsonlRecord, BehaviorRuleHit, BehaviorScope,
    DeviceGroupKey, PortGroupKey,
    rules::{BehaviorEvaluationOutput, DEFAULT_RULE_VERSION, complete_coverage},
};

fn window(minute: i64, hits: &[u64]) -> WindowEvaluation {
    let window = BehaviorWindow::new(FROM + minute * MINUTE, TO + minute * MINUTE).unwrap();
    let coverage = complete_coverage(window);
    let evaluated: Vec<_> = hits
        .iter()
        .map(|&id| (GatewayId(1), DeviceId(id)))
        .collect();
    let records = evaluated
        .iter()
        .map(|&(gateway_id, device_id)| BehaviorJsonlRecord {
            window,
            group: BehaviorGroupKey::Device(DeviceGroupKey {
                gateway_id,
                device_id,
                scope: BehaviorScope::Internet,
            }),
            coverage: coverage.clone(),
            features: BehaviorFeatureSummary {
                upload_bytes: 80_000_000,
                ..Default::default()
            },
            rules: BTreeMap::from([(
                BehaviorRuleId::SustainedUpload,
                BehaviorRuleHit {
                    rule_version: DEFAULT_RULE_VERSION.into(),
                    hit: true,
                },
            )]),
        })
        .collect();
    WindowEvaluation {
        output: BehaviorEvaluationOutput {
            window,
            coverage,
            records,
            rows_examined: 0,
            groups_tracked: 0,
            peer_entries_tracked: 0,
            estimated_memory_bytes: 0,
        },
        evaluated,
        skipped: vec![],
    }
}

fn partial(minute: i64, reason: Reason) -> WindowEvaluation {
    let mut evaluation = window(minute, &[]);
    let coverage = &mut evaluation.output.coverage;
    coverage.completeness = BehaviorCompleteness::Partial;
    coverage.reason_codes.insert(reason);
    coverage.scan_partial = true;
    evaluation
}

fn skipped(minute: i64) -> WindowEvaluation {
    let mut evaluation = window(minute, &[]);
    evaluation.skipped.push((GatewayId(1), DeviceId(1)));
    evaluation
}

fn tick(current: WindowEvaluation, late: Vec<WindowEvaluation>) -> BehaviorTickEvaluation {
    BehaviorTickEvaluation {
        generation: 1,
        rule_version: DEFAULT_RULE_VERSION.into(),
        computed_at_ms: current.output.window.to_ms() + 25,
        current,
        late,
    }
}

#[derive(Default)]
struct Fixture {
    metrics: BehaviorMetricsSnapshot,
    config: BehaviorConfig,
}

fn push(cache: &BehaviorCache, metrics: &mut BehaviorMetricsSnapshot, current: WindowEvaluation) {
    cache
        .publish(tick(current, vec![]), metrics, || Ok(()))
        .unwrap();
}

fn item(cache: &BehaviorCache) -> BehaviorItem {
    let mut snapshot = cache.handle().snapshot_for_client(None, DeviceId(1));
    assert_eq!(snapshot.items.len(), 1);
    snapshot.items.pop().unwrap()
}

#[test]
fn evaluated_partial_breaks_streaks_without_promoting_or_resolving() {
    let mut f = Fixture::default();
    let cache = BehaviorCache::new(&f.config);
    for minute in 0..=11 {
        let evaluation = match minute {
            0 | 2 | 3 => window(minute, &[1]),
            1 | 6 | 7 | 8 => {
                let mut v = partial(minute, Reason::BudgetGroupsExceeded);
                v.evaluated.push((GatewayId(1), DeviceId(1)));
                v
            }
            _ => window(minute, &[]),
        };
        push(&cache, &mut f.metrics, evaluation);
        let result = item(&cache);
        assert_eq!(
            result.state,
            match minute {
                0..=2 => Observing,
                3..=10 => Active,
                _ => Resolved,
            }
        );
        if matches!(minute, 1 | 6 | 7 | 8) {
            assert_eq!(
                result.outcome,
                SlotOutcome::Partial(BTreeSet::from([Reason::BudgetGroupsExceeded]))
            );
            assert_eq!((result.consecutive_hits, result.consecutive_misses), (0, 0));
        }
        if (3..=10).contains(&minute) {
            assert_eq!(result.active_since_window_end_ms, Some(TO + 3 * MINUTE));
        }
    }
    assert_eq!(item(&cache).consecutive_misses, 3);
}

#[test]
fn late_flip_retracts_activation_and_same_end_is_idempotent() {
    for incomplete in [false, true] {
        let mut f = Fixture::default();
        let cache = BehaviorCache::new(&f.config);
        for minute in [0, 1, 1] {
            push(&cache, &mut f.metrics, window(minute, &[1]));
        }
        assert_eq!(item(&cache).state, Active);
        assert_eq!(item(&cache).consecutive_hits, 2);
        for _ in 0..3 {
            let correction = if incomplete {
                partial(0, Reason::DroppedContributions)
            } else {
                window(0, &[])
            };
            cache
                .publish(
                    tick(window(1, &[1]), vec![correction]),
                    &mut f.metrics,
                    || Ok(()),
                )
                .unwrap();
            let result = item(&cache);
            assert_eq!(result.state, Observing);
            assert_eq!(result.consecutive_hits, 1);
            assert_eq!(result.active_since_window_end_ms, None);
            assert_eq!(result.last_evaluated_window_end_ms, TO + MINUTE);
            assert_eq!(f.metrics.late_refolds, 1);
        }
        cache
            .publish(
                tick(window(2, &[]), vec![window(0, &[1]), window(1, &[1])]),
                &mut f.metrics,
                || Ok(()),
            )
            .unwrap();
        assert_eq!(item(&cache).state, Active);
        assert_eq!(item(&cache).consecutive_misses, 1);
    }
}

#[test]
fn complete_absence_resolves_but_unknown_coverage_cannot_imply_a_miss() {
    let mut f = Fixture::default();
    let cache = BehaviorCache::new(&f.config);
    for minute in 0..2 {
        push(&cache, &mut f.metrics, window(minute, &[1]));
    }
    for (minute, reason) in [
        (2, Reason::ScanPartial),
        (3, Reason::NotReady),
        (4, Reason::SnapshotInconsistent),
    ] {
        let mut v = partial(minute, reason);
        if minute == 4 {
            v.output.coverage.completeness = BehaviorCompleteness::Unavailable;
        }
        push(&cache, &mut f.metrics, v);
        assert_eq!(item(&cache).state, Active);
        assert_eq!(item(&cache).consecutive_misses, 0);
    }
    // Resume within the allowed gap, then drop below the byte floor.
    push(&cache, &mut f.metrics, window(4, &[1]));
    for minute in 5..=7 {
        push(&cache, &mut f.metrics, window(minute, &[]));
        assert_eq!(item(&cache).outcome, SlotOutcome::CompleteMiss);
        assert!(item(&cache).features.is_none());
    }
    assert_eq!(item(&cache).state, Resolved);
}

#[test]
fn stale_threshold_is_strict_and_resumption_starts_a_fresh_streak() {
    let mut f = Fixture::default();
    let cache = BehaviorCache::new(&f.config);
    push(&cache, &mut f.metrics, window(0, &[1]));
    for minute in 1..=5 {
        push(&cache, &mut f.metrics, skipped(minute));
        let result = item(&cache);
        assert_eq!(result.last_evaluated_window_end_ms, TO);
        assert_eq!(result.consecutive_hits, u64::from(minute <= 3));
        assert_eq!(result.state, if minute <= 3 { Observing } else { Stale });
    }
    assert_eq!(f.metrics.stale_transitions, 1);
    push(&cache, &mut f.metrics, window(6, &[1]));
    assert_eq!(item(&cache).state, Observing);
    assert_eq!(item(&cache).consecutive_hits, 1);
}

#[test]
fn rule_change_and_cancelled_publication_are_atomic_for_cloned_handles() {
    let mut f = Fixture::default();
    let cache = BehaviorCache::new(&f.config);
    let handle = cache.handle().clone();
    let read = || handle.snapshot_for_client(None, DeviceId(1));
    push(&cache, &mut f.metrics, window(0, &[1]));
    let prior = read();
    let token = CancellationToken::new();
    let rejected = cache.publish(
        tick(window(1, &[1]), vec![window(0, &[])]),
        &mut f.metrics,
        || {
            token.cancel();
            if token.is_cancelled() {
                Err(Abort::Cancelled)
            } else {
                Ok(())
            }
        },
    );
    assert!(rejected.is_err());
    assert_eq!(read(), prior);
    assert_eq!(f.metrics.late_refolds, 0);
    cache.switch_rule_version("next".into());
    let reset = read();
    assert!(reset.items.is_empty());
    assert_eq!(reset.availability_state, AvailabilityState::NotReady);
    for (generation, version) in [(1, "next"), (2, DEFAULT_RULE_VERSION), (2, "next")] {
        let mut update = tick(window(1, &[1]), vec![]);
        update.generation = generation;
        update.rule_version = version.into();
        for hit in update.current.output.records[0].rules.values_mut() {
            hit.rule_version = version.into();
        }
        let accepted = cache.publish(update, &mut f.metrics, || Ok(())).is_ok();
        if generation == 2 && version == "next" {
            assert!(accepted);
            assert_eq!(item(&cache).state, Observing);
            assert_eq!(item(&cache).rule_version, version);
        } else {
            assert!(!accepted);
            assert_eq!(read(), reset);
        }
    }
}

#[tokio::test]
async fn restart_needs_ten_complete_minutes_and_cache_reads_do_not_lock_storage() {
    let mut state = CollectorState::new("synthetic");
    for _ in 0..2 {
        let config = BehaviorConfig::default();
        let cache = BehaviorCache::new(&config);
        let mut worker = scheduler(config, FROM + 1);
        state.behavior_cache = cache.handle();
        let reader = state.clone();
        let read = || reader.behavior_cache.snapshot_for_client(None, DeviceId(1));
        assert_eq!(read().availability_state, AvailabilityState::NotReady);
        worker.tick(TO, 1, &cache).await;
        assert_eq!(read().availability_state, AvailabilityState::NotReady);
        assert!(
            read()
                .coverage
                .unwrap()
                .reason_codes
                .contains(&Reason::NotReady)
        );
        worker.tick(TO + MINUTE + 25, 1, &cache).await;
        let _guard = state.traffic_queries.as_ref().unwrap().lock().unwrap();
        let ready = read();
        assert_eq!(ready.availability_state, AvailabilityState::Ready);
        assert_eq!(ready.computed_at_ms, Some(TO + MINUTE + 25));
        assert_eq!(ready.window.unwrap().from_ms(), FROM + MINUTE);
        assert_eq!(
            ready.coverage.unwrap().completeness,
            BehaviorCompleteness::Complete
        );
        assert!(ready.items.is_empty());
    }
}

#[tokio::test]
async fn eighty_candidates_reach_active_and_resolved_across_real_cursor_skips() {
    let config = BehaviorConfig::default();
    let cache = BehaviorCache::new(&config);
    let mut worker = scheduler(config, FROM);
    worker.window.rotate(TO);
    for minute in 0..10 {
        for id in 1..=80 {
            worker
                .window
                .apply(&GW.into(), change(id, FROM + minute * MINUTE));
        }
    }
    for offset in 0..13 {
        let end = TO + offset * MINUTE;
        worker.window.rotate(end);
        if (1..=5).contains(&offset) {
            for id in 1..=80 {
                let mut event = change(id, end - MINUTE);
                if offset == 5 {
                    event.download = 800_000_000;
                }
                worker.window.apply(&GW.into(), event);
            }
        }
        worker.tick(end, 1, &cache).await;
        assert_eq!(worker.metrics.candidates_evaluated_last, 32);
        assert_eq!(worker.metrics.candidates_skipped_last, 48);
        if offset == 1 {
            let skipped = cache.handle().snapshot_for_client(None, DeviceId(1));
            assert!(
                skipped
                    .coverage
                    .unwrap()
                    .reason_codes
                    .contains(&Reason::BudgetCandidatesExceeded)
            );
            assert_eq!(item(&cache).consecutive_hits, 1);
        }
        if matches!(offset, 4 | 12) {
            for id in 1..=80 {
                let snapshot = cache.handle().snapshot_for_client(None, DeviceId(id));
                assert_eq!(
                    snapshot.items[0].state,
                    if offset == 4 { Active } else { Resolved }
                );
            }
        }
    }
    assert_eq!(worker.metrics.cached_entries, 80);
    assert_eq!(worker.metrics.stale_transitions, 0);
    assert_eq!(worker.metrics.ticks_completed, 13);
    eprintln!("cache rotation {:?}", worker.metrics);
}

fn ports(minute: i64, count: u16, gateway: u64) -> WindowEvaluation {
    let mut v = window(minute, &[1]);
    v.evaluated[0].0 = GatewayId(gateway);
    let mut record = v.output.records.pop().unwrap();
    let verdict = record.rules.pop_first().unwrap().1;
    record
        .rules
        .insert(BehaviorRuleId::MultiPeerUpload, verdict);
    for client_port in 1..=count {
        record.group = BehaviorGroupKey::Port(PortGroupKey {
            gateway_id: GatewayId(gateway),
            device_id: DeviceId(1),
            client_ip: "::ffff:192.0.2.1"
                .parse::<std::net::IpAddr>()
                .unwrap()
                .into(),
            protocol: 6,
            client_port,
            scope: BehaviorScope::Internet,
        });
        v.output.records.push(record.clone());
    }
    v
}

#[test]
fn bounded_cache_expires_on_ttl_and_client_results_are_capped_in_key_order() {
    let mut f = Fixture::default();
    f.config.max_cached_entries = usize::MAX;
    let cache = BehaviorCache::new(&f.config);
    push(&cache, &mut f.metrics, ports(0, 1100, 1));
    assert_eq!(f.metrics.cached_entries, 1024);
    assert_eq!(f.metrics.cache_evictions, 76);
    let read = || cache.handle().snapshot_for_client(None, DeviceId(1));
    let first = read();
    assert_eq!(first.items.len(), 64);
    assert!(first.truncated);
    let mut keys = (1..=1100)
        .map(|p| format!("port:192.0.2.1:6:{p}"))
        .collect::<Vec<_>>();
    keys.sort();
    assert_eq!(
        first
            .items
            .iter()
            .map(|i| i.stable_group_id.clone())
            .collect::<Vec<_>>(),
        keys[76..140]
    );
    push(&cache, &mut f.metrics, ports(0, 1100, 1));
    assert_eq!(first, read());
    push(&cache, &mut f.metrics, skipped(29));
    assert_eq!(f.metrics.cached_entries, 1024);
    assert_eq!(f.metrics.stale_transitions, 1024);
    push(&cache, &mut f.metrics, skipped(30));
    assert_eq!(f.metrics.cached_entries, 0);
    assert_eq!(f.metrics.cache_evictions, 1100);
    assert!(read().items.is_empty());
}

#[test]
fn gateway_filter_isolates_identical_ports_and_active_survives_eviction() {
    let mut f = Fixture::default();
    f.config.max_cached_entries = 2;
    let cache = BehaviorCache::new(&f.config);
    for minute in 0..2 {
        push(&cache, &mut f.metrics, ports(minute, 1, 1));
    }
    let mut other = ports(2, 2, 2);
    other.skipped.push((GatewayId(1), DeviceId(1)));
    push(&cache, &mut f.metrics, other);
    let read = |gw| cache.handle().snapshot_for_client(gw, DeviceId(1));
    assert_eq!(read(None).items.len(), 2);
    assert_eq!(read(Some(GatewayId(1))).items[0].state, Active);
    assert_eq!(read(Some(GatewayId(2))).items[0].state, Observing);
    assert_eq!(
        read(Some(GatewayId(2))).items[0].stable_group_id,
        "port:192.0.2.1:6:2"
    );
    assert!(read(Some(GatewayId(3))).items.is_empty());
    assert_eq!(f.metrics.cache_evictions, 1);
}

#[test]
fn oldest_active_is_the_last_resort_and_version_mismatches_cannot_advance_state() {
    let mut f = Fixture::default();
    f.config.max_cached_entries = 2;
    let cache = BehaviorCache::new(&f.config);
    for minute in 0..2 {
        push(&cache, &mut f.metrics, window(minute, &[1, 2]));
    }
    let mut v = window(2, &[2, 3]);
    v.skipped.push((GatewayId(1), DeviceId(1)));
    push(&cache, &mut f.metrics, v);
    let read = |id| cache.handle().snapshot_for_client(None, DeviceId(id));
    assert!(read(1).items.is_empty());
    assert_eq!(read(2).items[0].state, Active);
    assert_eq!(read(3).items[0].state, Observing);
    let mut inconsistent = window(3, &[3]);
    inconsistent.output.records[0]
        .rules
        .values_mut()
        .next()
        .unwrap()
        .rule_version = "old".into();
    assert!(
        cache
            .publish(tick(inconsistent, vec![]), &mut f.metrics, || Ok(()))
            .is_err()
    );
    assert_eq!(read(3).items[0].state, Observing);
}

#[tokio::test]
async fn scheduler_retracts_both_hits_after_late_loss_and_drops_cancelled_updates() {
    let config = BehaviorConfig::default();
    let cache = BehaviorCache::new(&config);
    let token = CancellationToken::new();
    let mut worker = Scheduler::new(config, FROM, Arc::default(), token.clone());
    worker.window.rotate(TO);
    for minute in 0..10 {
        worker
            .window
            .apply(&GW.into(), change(1, FROM + minute * MINUTE));
    }
    worker.tick(TO, 1, &cache).await;
    worker.tick(TO + MINUTE, 1, &cache).await;
    assert_eq!(item(&cache).state, Active);

    worker.window.mark_loss(TO - MINUTE);
    worker.tick(TO + 2 * MINUTE, 1, &cache).await;
    let corrected = item(&cache);
    assert_eq!(worker.metrics.late_refolds, 2);
    assert_eq!(corrected.state, Observing);
    assert_eq!(
        corrected.outcome,
        SlotOutcome::Partial(BTreeSet::from([Reason::DroppedContributions]))
    );
    assert_eq!(corrected.consecutive_hits, 0);
    assert_eq!(corrected.last_evaluated_window_end_ms, TO + 2 * MINUTE);

    let read = || cache.handle().snapshot_for_client(None, DeviceId(1));
    let previous = read();
    token.cancel();
    worker.tick(TO + 20 * MINUTE, 1, &cache).await;
    assert_eq!(worker.metrics.ticks_cancelled, 1);
    assert_eq!(previous, read());
}

#[test]
fn window_wide_partial_breaks_hit_and_miss_streaks_when_evaluated_is_empty() {
    let mut f = Fixture::default();
    let cache = BehaviorCache::new(&f.config);

    // Hit(0) -> window-wide Partial(1, evaluated=[]) -> Hit(2) must NOT promote to Active.
    push(&cache, &mut f.metrics, window(0, &[1]));
    assert_eq!(item(&cache).state, Observing);
    assert_eq!(item(&cache).consecutive_hits, 1);

    push(
        &cache,
        &mut f.metrics,
        partial(1, Reason::DroppedContributions),
    );
    assert_eq!(item(&cache).state, Observing);
    assert_eq!(item(&cache).consecutive_hits, 0);
    assert_eq!(item(&cache).last_evaluated_window_end_ms, TO + MINUTE);

    push(&cache, &mut f.metrics, window(2, &[1]));
    assert_eq!(item(&cache).state, Observing);
    assert_eq!(item(&cache).consecutive_hits, 1);

    // Promote to Active with a second consecutive hit at minute 3.
    push(&cache, &mut f.metrics, window(3, &[1]));
    assert_eq!(item(&cache).state, Active);

    // Active -> Miss(4) -> Miss(5) -> window-wide Partial(6, evaluated=[]) -> Miss(7)
    // must NOT transition to Resolved across the Partial window.
    push(&cache, &mut f.metrics, window(4, &[]));
    push(&cache, &mut f.metrics, window(5, &[]));
    assert_eq!(item(&cache).state, Active);
    assert_eq!(item(&cache).consecutive_misses, 2);

    push(
        &cache,
        &mut f.metrics,
        partial(6, Reason::DroppedContributions),
    );
    assert_eq!(item(&cache).state, Active);
    assert_eq!(item(&cache).consecutive_misses, 0);
    assert_eq!(item(&cache).last_evaluated_window_end_ms, TO + 6 * MINUTE);

    push(&cache, &mut f.metrics, window(7, &[]));
    assert_eq!(item(&cache).state, Active);
    assert_eq!(item(&cache).consecutive_misses, 1);
}

#[test]
fn last_hit_evidence_persists_across_cooldown_resolution_and_recomputes_on_late_refold() {
    let mut f = Fixture::default();
    let cache = BehaviorCache::new(&f.config);

    // Hit at minute 0 and minute 1 -> Active, last_hit_window = minute 1 window.
    push(&cache, &mut f.metrics, window(0, &[1]));
    push(&cache, &mut f.metrics, window(1, &[1]));
    let active = item(&cache);
    assert_eq!(active.state, Active);
    assert_eq!(
        active.last_hit_window,
        Some(BehaviorWindow::new(FROM + MINUTE, TO + MINUTE).unwrap())
    );
    assert_eq!(
        active.last_hit_features.map(|feat| feat.upload_bytes),
        Some(80_000_000)
    );

    // Minute 2 miss (unmeasured) -> still Active, current features = None, last_hit preserved.
    push(&cache, &mut f.metrics, window(2, &[]));
    let cooling = item(&cache);
    assert_eq!(cooling.state, Active);
    assert_eq!(cooling.features, None);
    assert_eq!(
        cooling.last_hit_window,
        Some(BehaviorWindow::new(FROM + MINUTE, TO + MINUTE).unwrap())
    );
    assert_eq!(
        cooling.last_hit_features.map(|feat| feat.upload_bytes),
        Some(80_000_000)
    );

    // Minutes 3 and 4 misses -> Resolved, current features = None, last_hit still preserved.
    push(&cache, &mut f.metrics, window(3, &[]));
    push(&cache, &mut f.metrics, window(4, &[]));
    let resolved = item(&cache);
    assert_eq!(resolved.state, Resolved);
    assert_eq!(resolved.features, None);
    assert_eq!(
        resolved.last_hit_window,
        Some(BehaviorWindow::new(FROM + MINUTE, TO + MINUTE).unwrap())
    );
    assert_eq!(
        resolved.last_hit_features.map(|feat| feat.upload_bytes),
        Some(80_000_000)
    );

    // Late refold turning minute 1 into a miss rewinds last_hit_window back to minute 0.
    cache
        .publish(
            tick(window(5, &[]), vec![window(1, &[])]),
            &mut f.metrics,
            || Ok(()),
        )
        .unwrap();
    let refolded = item(&cache);
    assert_eq!(
        refolded.last_hit_window,
        Some(BehaviorWindow::new(FROM, TO).unwrap())
    );
    assert_eq!(
        refolded.last_hit_features.map(|feat| feat.upload_bytes),
        Some(80_000_000)
    );
}
