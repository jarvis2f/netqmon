use super::*;

const MINUTE_MS: i32 = 60_000;
const HOUR_MS: i32 = 60 * MINUTE_MS;
const DAY_MS: i32 = 24 * HOUR_MS;

fn fact(bucket_start_ms: i64, bucket_ms: i32, upload_bytes: u64) -> TrafficFact {
    TrafficFact {
        bucket_start_ms,
        bucket_ms,
        gateway_id: GatewayId(1),
        scope: FlowScope::Internet,
        direction: Direction::Upload,
        protocol: 6,
        ip_version: IpVersion::V4,
        device_id: DeviceId(2),
        application_id: ApplicationId(0),
        category_id: CategoryId(0),
        organization_id: OrganizationId(0),
        protocol_id: ProtocolId(3),
        domain_id: DomainId(4),
        remote_ip_id: RemoteIpId(5),
        upload_bytes,
        download_bytes: 0,
        packets: 0,
        flow_count: 0,
    }
}

fn correction(id: u64, fact: &TrafficFact, counter: Counter, delta: i128) -> Correction {
    Correction {
        correction_id: id,
        target: FactRef {
            fact: FactAddress::from(fact),
            counter,
        },
        delta,
        version: 1,
        observed_at_ms: ATTRIBUTION_WINDOW_MS,
    }
}

fn upload(aggregator: &HotAggregator, fact: &TrafficFact) -> u64 {
    aggregator
        .read(&FactAddress::from(fact))
        .unwrap()
        .unwrap()
        .upload_bytes
}

#[test]
fn fact_accumulation_matches_sum() {
    let first = TrafficFact {
        download_bytes: 19,
        packets: 3,
        flow_count: 1,
        ..fact(0, MINUTE_MS, 11)
    };
    let second = TrafficFact {
        download_bytes: 23,
        packets: 6,
        flow_count: 2,
        ..fact(0, MINUTE_MS, 13)
    };
    let other_protocol = TrafficFact {
        protocol_id: ProtocolId(6),
        ..first.clone()
    };
    let lifecycle_only = fact(i64::from(MINUTE_MS), MINUTE_MS, 0);
    let mut aggregator = HotAggregator::default();
    for input in [&first, &second, &other_protocol, &lifecycle_only] {
        aggregator.apply_fact(input).unwrap();
    }

    assert_eq!(
        aggregator.read(&FactAddress::from(&lifecycle_only)),
        Ok(None)
    );
    assert_eq!(
        aggregator.read(&FactAddress::from(&first)).unwrap(),
        Some(TrafficFact {
            upload_bytes: 24,
            download_bytes: 42,
            packets: 9,
            flow_count: 3,
            ..first
        })
    );
    assert_eq!(
        aggregator
            .read(&FactAddress::from(&other_protocol))
            .unwrap(),
        Some(other_protocol)
    );
}

#[test]
fn correction_pair_nets_to_zero() {
    let old = fact(0, MINUTE_MS, 50);
    let new = TrafficFact {
        application_id: ApplicationId(1),
        ..fact(0, MINUTE_MS, 0)
    };
    let mut aggregator = HotAggregator::default();
    aggregator.apply_fact(&old).unwrap();
    let debit = correction(1, &old, Counter::UploadBytes, -30);
    let mut credit = correction(2, &new, Counter::UploadBytes, 30);

    credit.version += 1;
    assert_eq!(
        aggregator.apply_correction_pair(&debit, &credit),
        Err(AggregateError::InvalidPair)
    );
    credit.version = debit.version;
    assert_eq!(
        aggregator.apply_correction_pair(&debit, &credit),
        Ok(ApplyOutcome::Applied)
    );
    assert_eq!(upload(&aggregator, &old), 20);
    assert_eq!(upload(&aggregator, &new), 30);
    assert_eq!(
        aggregator.apply_correction_pair(&debit, &credit),
        Ok(ApplyOutcome::Duplicate)
    );
    assert_eq!(upload(&aggregator, &old) + upload(&aggregator, &new), 50);
}

#[test]
fn duplicate_correction_id_is_idempotent() {
    let target = fact(0, MINUTE_MS, 0);
    let other = fact(i64::from(MINUTE_MS), MINUTE_MS, 10);
    let mut aggregator = HotAggregator::default();
    aggregator.apply_fact(&other).unwrap();
    let make_credit = |id| correction(id, &target, Counter::UploadBytes, 5);
    let credit = make_credit(0);
    let debit = correction(u64::MAX, &other, Counter::UploadBytes, -5);

    assert_eq!(
        aggregator.apply_correction(&credit),
        Ok(ApplyOutcome::Applied)
    );
    assert_eq!(
        aggregator.apply_correction(&credit),
        Ok(ApplyOutcome::Duplicate)
    );
    let conflicting = Correction {
        version: 2,
        ..credit
    };
    assert_eq!(
        aggregator.apply_correction(&conflicting),
        Err(AggregateError::CorrectionIdConflict { correction_id: 0 })
    );
    assert_eq!(
        aggregator.apply_correction_pair(&debit, &credit),
        Err(AggregateError::PartialReplay)
    );

    for id in 1..u64::try_from(MAX_CORRECTIONS).unwrap() - 1 {
        aggregator.apply_correction(&make_credit(id)).unwrap();
    }
    let extra = make_credit(u64::MAX - 1);
    assert_eq!(
        aggregator.apply_correction_pair(&debit, &extra),
        Err(AggregateError::CorrectionCapacity)
    );
    assert_eq!(upload(&aggregator, &other), 10);
    assert_eq!(aggregator.recorded_correction(debit.correction_id), None);
    assert_eq!(
        aggregator.apply_correction(&extra),
        Ok(ApplyOutcome::Applied)
    );
    assert_eq!(
        aggregator.apply_correction(&make_credit(u64::MAX)),
        Err(AggregateError::CorrectionCapacity)
    );
    assert_eq!(
        aggregator.apply_correction(&credit),
        Ok(ApplyOutcome::Duplicate)
    );
    assert_eq!(
        upload(&aggregator, &target),
        u64::try_from(MAX_CORRECTIONS).unwrap() * 5
    );
    let ledger_bytes = std::mem::size_of_val(
        aggregator
            .corrections
            .as_ref()
            .expect("correction log allocated")
            .slots
            .as_ref(),
    );
    assert!(ledger_bytes <= CORRECTION_SLOTS * 160);
}

#[test]
fn cross_bucket_correction_updates_target_bucket() {
    let source = fact(0, MINUTE_MS, 50);
    let later = fact(i64::from(MINUTE_MS), MINUTE_MS, 20);
    let day = fact(i64::from(DAY_MS), DAY_MS, 10);
    let mut aggregator = HotAggregator::default();
    for input in [&source, &day, &later] {
        aggregator.apply_fact(input).unwrap();
    }

    aggregator
        .apply_correction_pair(
            &correction(1, &source, Counter::UploadBytes, -30),
            &correction(2, &later, Counter::UploadBytes, 30),
        )
        .unwrap();
    aggregator
        .apply_correction_pair(
            &correction(3, &later, Counter::UploadBytes, -10),
            &correction(4, &day, Counter::UploadBytes, 10),
        )
        .unwrap();
    assert_eq!(upload(&aggregator, &source), 20);
    assert_eq!(upload(&aggregator, &later), 40);
    assert_eq!(upload(&aggregator, &day), 20);
}

#[test]
fn late_evidence_beyond_window_becomes_correction_not_dropped() {
    // The minute has expired. The hour owns its bytes and a new minute has
    // traffic of its own. Replaying against a different tier must not deduct
    // the same contribution again or undo the hour's new attribution.
    let hour = fact(0, HOUR_MS, 40_000);
    let day = fact(i64::from(DAY_MS), DAY_MS, 20_000);
    let observed_at_ms = 31 * i64::from(DAY_MS);
    let hot = fact(observed_at_ms, MINUTE_MS, 1_000);
    let expired = fact(0, MINUTE_MS, 0);
    let classified = TrafficFact {
        application_id: ApplicationId(1),
        ..hour.clone()
    };
    let debit = Correction {
        observed_at_ms,
        ..correction(1, &hour, Counter::UploadBytes, -40_000)
    };
    let credit = Correction {
        observed_at_ms,
        ..correction(2, &classified, Counter::UploadBytes, 40_000)
    };
    let mut aggregator = HotAggregator::default();
    for input in [&hour, &day, &hot] {
        aggregator.apply_fact(input).unwrap();
    }
    assert_eq!(
        aggregator.apply_attribution(1_000, &debit, &credit),
        Ok(ApplyOutcome::Applied)
    );
    for (leg, counterpart) in [(debit, credit), (credit, debit)] {
        assert_eq!(
            aggregator.recorded_correction(leg.correction_id),
            Some(RecordedCorrection {
                correction: leg,
                origin: CorrectionOrigin::Pair {
                    counterpart_id: counterpart.correction_id,
                    late_evidence: true,
                },
            })
        );
    }
    assert_eq!(
        aggregator.apply_attribution(1_000, &debit, &credit),
        Ok(ApplyOutcome::Duplicate)
    );
    for wrong_tier in [&expired, &day] {
        let retargeted = Correction {
            target: FactRef {
                fact: FactAddress::from(wrong_tier),
                ..debit.target
            },
            ..debit
        };
        assert_eq!(
            aggregator.apply_correction(&retargeted),
            Err(AggregateError::CorrectionIdConflict { correction_id: 1 })
        );
    }
    assert_eq!(upload(&aggregator, &hour), 0);
    assert_eq!(upload(&aggregator, &classified), 40_000);
    assert_eq!(upload(&aggregator, &day), 20_000);
    assert_eq!(upload(&aggregator, &hot), 1_000);
    assert_eq!(aggregator.read(&FactAddress::from(&expired)), Ok(None));

    for (window, window_ms) in [
        (AttributionWindow::Seconds30, 30_000),
        (AttributionWindow::Seconds60, 60_000),
        (AttributionWindow::Seconds120, 120_000),
    ] {
        let mut rejecting = HotAggregator::new(window, LateEvidencePolicy::RejectWithReason);
        rejecting.apply_fact(&hour).unwrap();
        assert_eq!(
            rejecting.apply_attribution(observed_at_ms - window_ms - 1, &debit, &credit),
            Err(AggregateError::LateEvidence {
                age_ms: i128::from(window_ms) + 1,
                window_ms,
            })
        );
        assert_eq!(rejecting.recorded_correction(debit.correction_id), None);
        assert_eq!(upload(&rejecting, &hour), 40_000);
        assert_eq!(
            rejecting.apply_attribution(observed_at_ms - window_ms, &debit, &credit),
            Ok(ApplyOutcome::Applied)
        );
        assert_eq!(
            rejecting.recorded_correction(debit.correction_id),
            Some(RecordedCorrection {
                correction: debit,
                origin: CorrectionOrigin::Pair {
                    counterpart_id: credit.correction_id,
                    late_evidence: false,
                },
            }),
        );
    }
}

#[test]
fn final_counts_never_negative_or_error_reported() {
    let old = fact(0, MINUTE_MS, 3);
    let new = fact(i64::from(MINUTE_MS), MINUTE_MS, 0);
    let mut aggregator = HotAggregator::default();
    aggregator.apply_fact(&old).unwrap();
    let debit = correction(1, &old, Counter::UploadBytes, -4);
    let credit = correction(2, &new, Counter::UploadBytes, 4);

    assert_eq!(
        aggregator.apply_correction_pair(&debit, &credit),
        Err(AggregateError::NegativeCount {
            counter: Counter::UploadBytes
        })
    );
    assert_eq!(upload(&aggregator, &old), 3);
    assert_eq!(aggregator.read(&FactAddress::from(&new)), Ok(None));
    assert_eq!(aggregator.recorded_correction(debit.correction_id), None);

    // Reject the whole pair if the credit overflows, even if the debit fits.
    let huge = correction(3, &new, Counter::UploadBytes, i128::MAX);
    aggregator.apply_correction(&huge).unwrap();
    aggregator.apply_fact(&old).unwrap();
    assert_eq!(
        aggregator.apply_correction_pair(&debit, &credit),
        Err(AggregateError::CounterOverflow)
    );
    assert_eq!(upload(&aggregator, &old), 6);
    assert_eq!(
        aggregator.read(&FactAddress::from(&new)),
        Err(AggregateError::CounterOverflow)
    );
    let reduce = correction(4, &new, Counter::UploadBytes, -(i128::MAX - 1));
    aggregator.apply_correction(&reduce).unwrap();
    assert_eq!(
        aggregator.apply_correction_pair(&debit, &credit),
        Ok(ApplyOutcome::Applied)
    );
    assert_eq!(upload(&aggregator, &old), 2);
    assert_eq!(upload(&aggregator, &new), 5);
}

#[test]
fn totals_conserved_after_mixed_facts_and_corrections() {
    let old = TrafficFact {
        download_bytes: 30,
        packets: 10,
        flow_count: 4,
        ..fact(0, MINUTE_MS, u64::MAX)
    };
    let new = TrafficFact {
        download_bytes: 70,
        packets: 13,
        flow_count: 9,
        ..fact(i64::from(HOUR_MS), HOUR_MS, 20)
    };
    let mut aggregator = HotAggregator::default();
    for input in [&old, &new] {
        aggregator.apply_fact(input).unwrap();
    }
    aggregator
        .apply_correction(&correction(1, &old, Counter::UploadBytes, 15))
        .unwrap();
    for (id, counter, amount) in [
        (2, Counter::UploadBytes, 25),
        (4, Counter::DownloadBytes, 10),
        (6, Counter::Packets, 5),
        (8, Counter::FlowCount, 2),
    ] {
        aggregator
            .apply_correction_pair(
                &correction(id, &old, counter, -amount),
                &correction(id + 1, &new, counter, amount),
            )
            .unwrap();
    }
    aggregator
        .apply_correction(&correction(10, &new, Counter::Packets, -2))
        .unwrap();

    let read = |fact| aggregator.read(&FactAddress::from(fact)).unwrap().unwrap();
    let a = read(&old);
    let b = read(&new);
    assert_eq!(
        i128::from(a.upload_bytes) + i128::from(b.upload_bytes),
        i128::from(u64::MAX) + 35
    );
    assert_eq!(a.download_bytes + b.download_bytes, 100);
    assert_eq!(a.packets + b.packets, 21);
    assert_eq!(a.flow_count + b.flow_count, 13);
}

#[test]
fn fact_address_layout_and_memory_footprint() {
    assert!(std::mem::size_of::<FactAddress>() <= 72);
    assert_eq!(std::mem::size_of::<FactAddress>(), 64);
    assert_eq!(std::mem::size_of::<RegularCounters>(), 32);

    let mut empty = HotAggregator::default();
    assert!(empty.corrections.is_none());
    assert!(empty.overflow_facts.is_empty());
    assert_eq!(empty.overflow_facts.capacity(), 0);
    assert_eq!(empty.fact_count(), 0);

    for id in 1..=10_000_u64 {
        let mut entry = fact(
            i64::try_from(id % 100).unwrap() * i64::from(MINUTE_MS),
            MINUTE_MS,
            id,
        );
        entry.remote_ip_id = RemoteIpId(id);
        empty.apply_fact(&entry).unwrap();
    }
    assert_eq!(empty.fact_count(), 10_000);
    assert!(empty.corrections.is_none());
    assert!(empty.overflow_facts.is_empty());
    assert_eq!(empty.overflow_facts.capacity(), 0);
    let entry_bytes = empty.fact_count()
        * (std::mem::size_of::<FactAddress>() + std::mem::size_of::<RegularCounters>());
    assert_eq!(entry_bytes, 960_000);
}

#[test]
fn transient_u64_max_plus_u64_max_overflow_demotes_and_isolates_windows() {
    let overflow_fact = fact(0, MINUTE_MS, u64::MAX);
    let valid_fact = fact(i64::from(HOUR_MS), MINUTE_MS, 42);
    let mut aggregator = HotAggregator::default();

    aggregator.apply_fact(&overflow_fact).unwrap();
    assert!(aggregator.overflow_facts.is_empty());
    assert_eq!(aggregator.fact_count(), 1);

    // u64::MAX + u64::MAX promotes transiently to overflow_facts without losing fact_count.
    aggregator.apply_fact(&overflow_fact).unwrap();
    aggregator.apply_fact(&valid_fact).unwrap();
    assert_eq!(aggregator.overflow_facts.len(), 1);
    assert!(!aggregator.facts.contains_key(&0));
    assert_eq!(aggregator.fact_count(), 2);
    assert_eq!(
        aggregator.read(&FactAddress::from(&overflow_fact)),
        Err(AggregateError::CounterOverflow)
    );
    assert_eq!(upload(&aggregator, &valid_fact), 42);

    // Window isolation: querying only the valid hour succeeds without CounterOverflow.
    let valid_rows: Vec<_> = aggregator
        .facts_by_bucket(TimeWindow {
            from_ms: i64::from(HOUR_MS),
            to_ms: 2 * i64::from(HOUR_MS),
        })
        .collect();
    assert_eq!(valid_rows.len(), 1);
    assert_eq!(valid_rows[0].1.as_ref().unwrap().upload_bytes, 42);

    let overflow_rows: Vec<_> = aggregator
        .facts_by_bucket(TimeWindow {
            from_ms: 0,
            to_ms: i64::from(HOUR_MS),
        })
        .collect();
    assert_eq!(overflow_rows.len(), 1);
    assert_eq!(overflow_rows[0].1, Err(AggregateError::CounterOverflow));

    let dirty_valid: Vec<_> = aggregator.facts_for_buckets([i64::from(HOUR_MS)]).collect();
    assert_eq!(dirty_valid.len(), 1);
    assert!(dirty_valid[0].1.is_ok());

    let dirty_overflow: Vec<_> = aggregator.facts_for_buckets([0]).collect();
    assert_eq!(dirty_overflow.len(), 1);
    assert_eq!(dirty_overflow[0].1, Err(AggregateError::CounterOverflow));

    assert_eq!(
        aggregator
            .bucket_starts_before(i64::from(HOUR_MS))
            .collect::<Vec<_>>(),
        vec![0]
    );

    // Negative correction brings count back into u64 range and demotes to regular facts.
    let pull_back = -i128::from(u64::MAX) - 10;
    aggregator
        .apply_correction(&correction(
            1,
            &overflow_fact,
            Counter::UploadBytes,
            pull_back,
        ))
        .unwrap();
    assert!(aggregator.overflow_facts.is_empty());
    assert_eq!(aggregator.overflow_facts.capacity(), 0);
    assert_eq!(aggregator.fact_count(), 2);
    assert_eq!(upload(&aggregator, &overflow_fact), u64::MAX - 10);

    let all_rows: Vec<_> = aggregator
        .facts(TimeWindow {
            from_ms: 0,
            to_ms: 2 * i64::from(HOUR_MS),
        })
        .map(Result::unwrap)
        .collect();
    assert_eq!(all_rows.len(), 2);
    let total_upload: i128 = all_rows
        .iter()
        .map(|row| i128::from(row.upload_bytes))
        .sum();
    assert_eq!(
        total_upload,
        i128::from(u64::MAX) + i128::from(u64::MAX) + pull_back + 42
    );
}

#[test]
fn correction_log_grows_from_zero_to_64_to_8192_and_enforces_capacity() {
    let base = fact(0, MINUTE_MS, 10);
    let mut aggregator = HotAggregator::default();
    aggregator.apply_fact(&base).unwrap();
    assert!(aggregator.corrections.is_none());

    // Failed correction must not eagerly allocate the log.
    assert_eq!(
        aggregator.apply_correction(&correction(1, &base, Counter::UploadBytes, -11)),
        Err(AggregateError::NegativeCount {
            counter: Counter::UploadBytes
        })
    );
    assert!(aggregator.corrections.is_none());

    aggregator
        .apply_correction(&correction(1, &base, Counter::UploadBytes, 1))
        .unwrap();
    assert_eq!(aggregator.corrections.as_ref().unwrap().slots.len(), 64);

    for id in 2..=32_u64 {
        aggregator
            .apply_correction(&correction(id, &base, Counter::UploadBytes, 1))
            .unwrap();
    }
    assert_eq!(aggregator.corrections.as_ref().unwrap().slots.len(), 64);

    aggregator
        .apply_correction(&correction(33, &base, Counter::UploadBytes, 1))
        .unwrap();
    assert_eq!(aggregator.corrections.as_ref().unwrap().slots.len(), 128);

    for id in 34..=u64::try_from(MAX_CORRECTIONS).unwrap() {
        aggregator
            .apply_correction(&correction(id, &base, Counter::UploadBytes, 1))
            .unwrap();
    }
    assert_eq!(
        aggregator.corrections.as_ref().unwrap().slots.len(),
        CORRECTION_SLOTS
    );
    assert_eq!(
        aggregator.apply_correction(&correction(
            u64::try_from(MAX_CORRECTIONS + 1).unwrap(),
            &base,
            Counter::UploadBytes,
            1
        )),
        Err(AggregateError::CorrectionCapacity)
    );
    assert_eq!(
        aggregator.apply_correction(&correction(1, &base, Counter::UploadBytes, 1)),
        Ok(ApplyOutcome::Duplicate)
    );
    assert_eq!(
        aggregator.apply_correction(&Correction {
            delta: 2,
            ..correction(1, &base, Counter::UploadBytes, 1)
        }),
        Err(AggregateError::CorrectionIdConflict { correction_id: 1 })
    );

    aggregator.reset_correction_log();
    assert!(aggregator.corrections.is_none());
}
