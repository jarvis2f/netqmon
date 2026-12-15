use super::*;

#[test]
fn rust_covers_all_14_dimensions_across_hot_and_cold_tiers() {
    let (_dir, backend, hot_from, minute) = seed_mixed_four_tier_dataset();
    let dimensions = [
        Dimension::Total,
        Dimension::Gateway,
        Dimension::Scope,
        Dimension::Direction,
        Dimension::TransportProtocol,
        Dimension::IpVersion,
        Dimension::Device,
        Dimension::Application,
        Dimension::Category,
        Dimension::Organization,
        Dimension::Protocol,
        Dimension::ApplicationProtocol,
        Dimension::Domain,
        Dimension::Destination,
    ];
    let engine = QueryEngine::new(QueryLimits::default()).unwrap();

    for dimension in dimensions {
        let request = QueryPlan {
            dimension,
            ..plan(0, hot_from + 2 * minute)
        };
        let detail = engine.execute(&backend, request).unwrap();
        assert!(!detail.rows.is_empty(), "dimension {dimension:?}");
        assert!(detail.pruning.selected_parts >= 3);
        assert_eq!(
            detail.rows.iter().map(|row| row.upload_bytes).sum::<u64>(),
            2_130
        );
        assert_eq!(
            detail
                .rows
                .iter()
                .map(|row| row.download_bytes)
                .sum::<u64>(),
            1_065
        );

        let mut rollup: Vec<_> = engine
            .execute_rollup(&backend, request, RollupProjection::default())
            .unwrap()
            .rows
            .into_iter()
            .map(|row| row.traffic)
            .collect();
        let mut detail = detail.rows;
        rollup.sort_unstable_by_key(|row| row.key);
        detail.sort_unstable_by_key(|row| row.key);
        assert_eq!(rollup, detail, "rollup dimension {dimension:?}");
    }
}

#[test]
fn rust_covers_all_rollup_projection_filters_and_charts() {
    let (_dir, backend, hot_from, minute) = seed_mixed_four_tier_dataset();
    let engine = QueryEngine::new(QueryLimits::default()).unwrap();

    let gw1 = GatewayId(
        backend
            .dictionary_id(DictionaryKind::Gateway, "gw-1")
            .unwrap(),
    );
    let app_b = ApplicationId(
        backend
            .dictionary_id(DictionaryKind::Application, "app-b")
            .unwrap(),
    );
    let proto_quic = ProtocolId(
        backend
            .dictionary_id(DictionaryKind::Protocol, "quic")
            .unwrap(),
    );
    let cat_2 = CategoryId(
        backend
            .dictionary_id(DictionaryKind::Category, "cat-2")
            .unwrap(),
    );
    let mac2_arr: [u8; 6] = [2, 0, 0, 0, 0, 2];
    let dev2 = (1..=16)
        .map(DeviceId)
        .find(|id| backend.device_identity(*id) == Some(("gw-1", mac2_arr)))
        .unwrap();

    let projections = [
        RollupProjection {
            scope: Some(FlowScope::Internet),
            ..RollupProjection::default()
        },
        RollupProjection {
            direction: Some(Direction::Download),
            ..RollupProjection::default()
        },
        RollupProjection {
            gateway_id: Some(gw1),
            ..RollupProjection::default()
        },
        RollupProjection {
            device_id: Some(dev2),
            ..RollupProjection::default()
        },
        RollupProjection {
            application_id: Some(app_b),
            ..RollupProjection::default()
        },
        RollupProjection {
            protocol_id: Some(proto_quic),
            ..RollupProjection::default()
        },
        RollupProjection {
            category_id: Some(cat_2),
            ..RollupProjection::default()
        },
        RollupProjection {
            application_category: true,
            chart_bucket_ms: Some(5 * minute),
            scope: Some(FlowScope::Internet),
            ..RollupProjection::default()
        },
        RollupProjection {
            application_category: true,
            chart_bucket_ms: Some(HOUR),
            ..RollupProjection::default()
        },
    ];

    for (projection, expected_upload) in projections
        .into_iter()
        .zip([1600, 600, 1530, 500, 700, 700, 700, 1600, 2130])
    {
        for dimension in [
            Dimension::Total,
            Dimension::Application,
            Dimension::ApplicationProtocol,
            Dimension::Destination,
        ] {
            let req = QueryPlan {
                dimension,
                ..plan(0, hot_from + 2 * minute)
            };
            let res = engine.execute_rollup(&backend, req, projection).unwrap();
            assert_eq!(
                res.rows
                    .iter()
                    .map(|row| row.traffic.upload_bytes)
                    .sum::<u64>(),
                expected_upload,
                "{dimension:?} {projection:?}"
            );
            assert!(
                res.rows
                    .iter()
                    .all(|row| row.category.is_some() == projection.application_category)
            );
            assert_eq!(
                res.pruning
                    .tiers
                    .iter()
                    .map(|slice| slice.tier)
                    .collect::<Vec<_>>(),
                [Tier::Day, Tier::Hour, Tier::Minute]
            );
        }
    }

    let distinct = engine
        .execute_distinct_application_clients(
            &backend,
            TimeWindow {
                from_ms: 0,
                to_ms: hot_from + 2 * minute,
            },
        )
        .unwrap();
    assert!(!distinct.is_empty());
    assert!(
        distinct
            .iter()
            .all(|(_, _, dev)| *dev != DeviceId::UNIDENTIFIED)
    );
}

#[test]
fn rust_rollup_page_high_cardinality_ipv4_ipv6_domain_and_offset() {
    let (_dir, mut backend) = setup();
    let minute = i64::from(Tier::Minute.bucket_ms());
    let hot_from = 3 * DAY - 2 * HOUR;

    let mut cold_flows = Vec::with_capacity(2_500);
    let mut cold_attrs = Vec::with_capacity(2_500);
    for i in 0..2_500u32 {
        let a = ((i >> 8) & 0xff) as u8;
        let b = (i & 0xff) as u8;
        cold_flows.push(FlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: vec![10, 0, 0, 2],
            client_port: 20_000 + i,
            remote_ip: vec![198, 51, a, b],
            remote_port: 443,
            scope: FlowScope::Internet as i32,
            direction: Direction::Upload as i32,
            lifecycle: FlowLifecycle::Ended as i32,
            first_seen_unix_ms: u64::try_from(DAY).unwrap(),
            last_seen_unix_ms: u64::try_from(DAY + 1).unwrap(),
            upload_bytes: 100 + u64::from(i % 10),
            download_bytes: 50,
            packets: 1,
            ..FlowDelta::default()
        });
        cold_attrs.push(FlowAttribution {
            domain: Some(if i % 3 == 0 {
                "unknown".into()
            } else {
                format!("host-{i:04}.example")
            }),
            ..FlowAttribution::default()
        });
    }
    backend
        .append_batch(
            &TelemetryBatch {
                gateway_id: "gateway".into(),
                boot_id: "boot".into(),
                sequence: 1,
                sent_at: u64::try_from(DAY).unwrap(),
                flows: cold_flows,
                ..TelemetryBatch::default()
            },
            &cold_attrs,
            u64::try_from(DAY).unwrap(),
        )
        .unwrap();
    maintain(&mut backend);

    let mut hot_flows = Vec::with_capacity(2_004);
    let mut hot_attrs = Vec::with_capacity(2_004);
    for i in 2_500..4_500u32 {
        let a = ((i >> 8) & 0xff) as u8;
        let b = (i & 0xff) as u8;
        hot_flows.push(FlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: vec![10, 0, 0, 2],
            client_port: 20_000 + i,
            remote_ip: vec![198, 51, a, b],
            remote_port: 443,
            scope: FlowScope::Internet as i32,
            direction: Direction::Upload as i32,
            lifecycle: FlowLifecycle::Ended as i32,
            first_seen_unix_ms: u64::try_from(hot_from).unwrap(),
            last_seen_unix_ms: u64::try_from(hot_from + 1).unwrap(),
            upload_bytes: 100 + u64::from(i % 10),
            download_bytes: 50,
            packets: 1,
            ..FlowDelta::default()
        });
        hot_attrs.push(FlowAttribution {
            domain: Some(format!("host-{i:04}.example")),
            ..FlowAttribution::default()
        });
    }
    let tie_ips: [(u32, Vec<u8>, &str); 4] = [
        (
            6,
            vec![0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
            "tie-z.example",
        ),
        (4, vec![10, 0, 0, 99], "tie-a.example"),
        (
            6,
            vec![0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            "tie-m.example",
        ),
        (4, vec![192, 0, 2, 99], "unknown"),
    ];
    for (idx, (ip_version, remote_ip, domain)) in tie_ips.into_iter().enumerate() {
        let client_ip = if ip_version == 6 {
            vec![0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]
        } else {
            vec![10, 0, 0, 2]
        };
        hot_flows.push(FlowDelta {
            ip_version,
            protocol: 6,
            client_ip,
            client_port: 55_000 + u32::try_from(idx).unwrap(),
            remote_ip,
            remote_port: 443,
            scope: FlowScope::Internet as i32,
            direction: Direction::Upload as i32,
            lifecycle: FlowLifecycle::Ended as i32,
            first_seen_unix_ms: u64::try_from(hot_from).unwrap(),
            last_seen_unix_ms: u64::try_from(hot_from + 1).unwrap(),
            upload_bytes: 999_999,
            download_bytes: 0,
            packets: 1,
            ..FlowDelta::default()
        });
        hot_attrs.push(FlowAttribution {
            domain: Some(domain.into()),
            ..FlowAttribution::default()
        });
    }

    backend
        .append_batch(
            &TelemetryBatch {
                gateway_id: "gateway".into(),
                boot_id: "boot".into(),
                sequence: 2,
                sent_at: u64::try_from(hot_from).unwrap(),
                flows: hot_flows,
                ..TelemetryBatch::default()
            },
            &hot_attrs,
            u64::try_from(hot_from).unwrap(),
        )
        .unwrap();

    let engine = QueryEngine::new(QueryLimits::default()).unwrap();
    let window = TimeWindow {
        from_ms: DAY,
        to_ms: hot_from + minute,
    };

    let dest_page = engine
        .execute_rollup_page(
            &backend,
            QueryPlan {
                window,
                tier: None,
                dimension: Dimension::Destination,
                limit: 10,
                offset: 0,
            },
            RollupProjection::default(),
        )
        .unwrap();
    assert_eq!(dest_page.total, 4_504);
    assert_eq!(dest_page.rows.len(), 10);
    let resolved_top4: Vec<&str> = dest_page.rows[..4]
        .iter()
        .map(|row| match row.traffic.key {
            FactKey::Destination(id) => backend.resolve(DictionaryKind::RemoteIp, id.0).unwrap(),
            _ => unreachable!(),
        })
        .collect();
    assert_eq!(
        resolved_top4,
        vec!["10.0.0.99", "2001:db8::1", "2001:db8::2", "192.0.2.99"]
    );

    let tail = engine
        .execute_rollup_page(
            &backend,
            QueryPlan {
                window,
                tier: None,
                dimension: Dimension::Destination,
                limit: 50,
                offset: 4_500,
            },
            RollupProjection::default(),
        )
        .unwrap();
    assert_eq!(tail.total, 4_504);
    assert_eq!(tail.rows.len(), 4);

    let past_end = engine
        .execute_rollup_page(
            &backend,
            QueryPlan {
                window,
                tier: None,
                dimension: Dimension::Destination,
                limit: 50,
                offset: 4_504,
            },
            RollupProjection::default(),
        )
        .unwrap();
    assert_eq!(past_end.total, 4_504);
    assert!(past_end.rows.is_empty());

    let domain_page = engine
        .execute_rollup_page(
            &backend,
            QueryPlan {
                window,
                tier: None,
                dimension: Dimension::Domain,
                limit: 10,
                offset: 0,
            },
            RollupProjection::default(),
        )
        .unwrap();
    assert!(domain_page.total > 3_000);
    assert_eq!(
        domain_page.rows[0].traffic.key,
        FactKey::Domain(DomainId(0))
    );
}

#[test]
fn rust_counter_overflow_window_local_cross_part_and_u128_sort() {
    let (_dir, mut backend) = setup();
    let minute = i64::from(Tier::Minute.bucket_ms());
    let hot_from = 3 * DAY - 2 * HOUR;

    maintain(&mut backend);
    let (archive, state, _) = backend.query_state().unwrap();
    let mut f1 = fact(DAY);
    f1.upload_bytes = u64::MAX;
    f1.download_bytes = u64::MAX;
    let mut f2 = fact(DAY + HOUR);
    f2.upload_bytes = 1;
    f2.download_bytes = 0;
    let mut f3 = fact(DAY + 2 * HOUR);
    f3.upload_bytes = 42;
    f3.download_bytes = 7;
    let p1 = seal(archive, 2, &[f1]).unwrap();
    let p2 = seal(archive, 3, &[f2]).unwrap();
    let p3 = seal(archive, 4, &[f3]).unwrap();
    let mut manifest = Manifest::new(2, vec![p1, p2, p3]);
    manifest.archive = Some(state);
    manifest::commit(archive, &manifest).unwrap();

    let engine = QueryEngine::new(QueryLimits::default()).unwrap();

    let single = engine.execute(&backend, plan(DAY, DAY + HOUR)).unwrap();
    assert_eq!(single.rows[0].upload_bytes, u64::MAX);
    assert_eq!(single.rows[0].download_bytes, u64::MAX);

    let valid = engine
        .execute(&backend, plan(DAY + 2 * HOUR, DAY + 3 * HOUR))
        .unwrap();
    assert_eq!(valid.rows[0].upload_bytes, 42);

    let overflow_win = TimeWindow {
        from_ms: DAY,
        to_ms: DAY + 2 * HOUR,
    };
    assert!(matches!(
        engine.execute(
            &backend,
            QueryPlan {
                window: overflow_win,
                ..plan(DAY, DAY)
            }
        ),
        Err(QueryError::Io(_))
    ));
    assert!(matches!(
        engine.execute_rollup(
            &backend,
            QueryPlan {
                window: overflow_win,
                ..plan(DAY, DAY)
            },
            RollupProjection::default(),
        ),
        Err(QueryError::Io(_))
    ));
    assert!(matches!(
        engine.execute_rollup_page(
            &backend,
            QueryPlan {
                window: overflow_win,
                dimension: Dimension::Destination,
                ..plan(DAY, DAY)
            },
            RollupProjection::default(),
        ),
        Err(QueryError::Io(_))
    ));

    let mut hot = HotAggregator::default();
    let mut ov = fact(hot_from);
    ov.bucket_ms = Tier::Minute.bucket_ms();
    ov.upload_bytes = u64::MAX;
    hot.apply_fact(&ov).unwrap();
    hot.apply_fact(&ov).unwrap();
    let mut ok = fact(hot_from + minute);
    ok.bucket_ms = Tier::Minute.bucket_ms();
    ok.upload_bytes = 55;
    hot.apply_fact(&ok).unwrap();

    let mut cache = PartCache::default();
    let ok_res = query_hot(
        &mut cache,
        &hot,
        plan(hot_from + minute, hot_from + 2 * minute),
    )
    .unwrap();
    assert_eq!(ok_res[0].upload_bytes, 55);

    let ov_err = query_hot(&mut cache, &hot, plan(hot_from, hot_from + minute)).unwrap_err();
    assert!(ov_err.to_string().contains("CounterOverflow"));
}

#[test]
fn rust_engine_enforces_budgets_memory_limit_timeout_and_row_group_skipping() {
    let (_dir, mut backend) = setup();
    maintain(&mut backend);
    let (archive, state, _) = backend.query_state().unwrap();
    let mut facts = Vec::with_capacity(65_537);
    for i in 0..65_536u64 {
        let mut f = fact(DAY);
        f.remote_ip_id = RemoteIpId(i % 200);
        facts.push(f);
    }
    facts.push(fact(DAY + HOUR));
    let part = seal(archive, 2, &facts).unwrap();
    let mut manifest = Manifest::new(2, vec![part.clone()]);
    manifest.archive = Some(state);
    manifest::commit(archive, &manifest).unwrap();

    let rust_engine = QueryEngine::new(QueryLimits::default()).unwrap();
    rust_exec::RUST_DECODED_ROW_GROUPS.set(0);
    let res = rust_engine
        .execute(&backend, plan(DAY + HOUR, DAY + 2 * HOUR))
        .unwrap();
    assert_eq!(res.pruning.pruned_row_groups, 1);
    assert_eq!(rust_exec::RUST_DECODED_ROW_GROUPS.get(), 1);
    assert_eq!(res.rows[0].upload_bytes, 19);

    let rows = rust_engine
        .execute_rollup(
            &backend,
            QueryPlan {
                dimension: Dimension::Destination,
                limit: 10,
                ..plan(DAY, DAY + HOUR)
            },
            RollupProjection::default(),
        )
        .unwrap()
        .rows;
    assert_eq!(rows.len(), 200);

    for (limits, expected_resource) in [
        (
            QueryLimits {
                scan_parts: 0,
                ..QueryLimits::default()
            },
            "Parquet parts",
        ),
        (
            QueryLimits {
                scan_bytes: 1,
                ..QueryLimits::default()
            },
            "Parquet bytes",
        ),
        (
            QueryLimits {
                scan_rows: 1,
                ..QueryLimits::default()
            },
            "Parquet rows",
        ),
    ] {
        let e = QueryEngine::new(limits).unwrap();
        let err = e.execute(&backend, plan(DAY, DAY + HOUR)).unwrap_err();
        assert!(
            matches!(err, QueryError::ScanBudget(res) if res == expected_resource),
            "expected {expected_resource}, got {err:?}"
        );
    }

    let mem_engine = QueryEngine::new(QueryLimits {
        memory_limit_bytes: 512,
        ..QueryLimits::default()
    })
    .unwrap();
    let mem_err = mem_engine
        .execute(
            &backend,
            QueryPlan {
                dimension: Dimension::Destination,
                ..plan(DAY, DAY + HOUR)
            },
        )
        .unwrap_err();
    assert!(matches!(mem_err, QueryError::ResourceLimit(_)));

    let timeout_engine = QueryEngine::new(QueryLimits {
        timeout: Duration::from_nanos(1),
        ..QueryLimits::default()
    })
    .unwrap();
    std::thread::sleep(Duration::from_millis(1));
    let timeout_err = timeout_engine
        .execute(&backend, plan(DAY, DAY + HOUR))
        .unwrap_err();
    assert!(matches!(timeout_err, QueryError::TimedOut));
}

#[test]
fn benchmark_24h_continuous_write_p95_rust() {
    use netqmon_protocol::v1::DeviceObservation;

    let (_dir, mut backend) = setup();
    let minute = i64::from(Tier::Minute.bucket_ms());
    let now_24h = 2 * DAY + 2 * HOUR;
    let hot_from = now_24h - 2 * HOUR;

    let devices: Vec<Vec<u8>> = (0..10u8).map(|i| vec![2, 0, 0, 0, 0, i + 1]).collect();
    let dev_obs: Vec<DeviceObservation> = devices
        .iter()
        .enumerate()
        .map(|(i, mac)| DeviceObservation {
            mac: mac.clone(),
            ip: vec![10, 0, 0, u8::try_from(i + 2).unwrap()],
            hostname: format!("dev-{i}"),
            last_seen_unix_ms: u64::try_from(DAY).unwrap(),
            dhcp: None,
        })
        .collect();

    let mut seq = 1u64;
    for hour_idx in 0..24i64 {
        let ts = DAY + 2 * HOUR + hour_idx * HOUR;
        let mut flows = Vec::with_capacity(100);
        let mut attrs = Vec::with_capacity(100);
        for k in 0..100u32 {
            let dest_idx = (hour_idx as u32 * 7 + k) % 200;
            flows.push(FlowDelta {
                ip_version: 4,
                protocol: if k % 2 == 0 { 6 } else { 17 },
                client_ip: vec![10, 0, 0, u8::try_from((k % 10) + 2).unwrap()],
                client_port: 30_000 + k,
                remote_ip: vec![
                    198,
                    51,
                    u8::try_from(dest_idx / 256).unwrap(),
                    u8::try_from(dest_idx % 256).unwrap(),
                ],
                remote_port: 443,
                scope: FlowScope::Internet as i32,
                direction: if k % 3 == 0 {
                    Direction::Download as i32
                } else {
                    Direction::Upload as i32
                },
                lifecycle: FlowLifecycle::Ended as i32,
                first_seen_unix_ms: u64::try_from(ts).unwrap(),
                last_seen_unix_ms: u64::try_from(ts + 1).unwrap(),
                client_mac: devices[(k as usize) % devices.len()].clone(),
                upload_bytes: 1_000 + u64::from(k) * 17,
                download_bytes: 2_000 + u64::from(k) * 23,
                packets: 3,
                ..FlowDelta::default()
            });
            attrs.push(FlowAttribution {
                application_id: format!("app-{}", k % 20),
                category_id: format!("cat-{}", k % 5),
                organization_id: format!("org-{}", k % 8),
                protocol_id: if k % 2 == 0 {
                    "tls".into()
                } else {
                    "quic".into()
                },
                domain: Some(format!("dom-{}.example", dest_idx % 80)),
                ..FlowAttribution::default()
            });
        }
        let batch = TelemetryBatch {
            gateway_id: "gateway".into(),
            boot_id: "boot".into(),
            sequence: seq,
            sent_at: u64::try_from(ts).unwrap(),
            device_observations: if seq == 1 {
                dev_obs.clone()
            } else {
                Vec::new()
            },
            flows,
            ..TelemetryBatch::default()
        };
        backend.append_batch(&batch, &attrs, batch.sent_at).unwrap();
        seq += 1;
    }
    backend
        .maintain_traffic(u64::try_from(now_24h).unwrap(), POLICY)
        .unwrap();

    let window_24h = TimeWindow {
        from_ms: DAY + 2 * HOUR,
        to_ms: now_24h,
    };
    let rust_engine = QueryEngine::new(QueryLimits::default()).unwrap();
    rust_engine
        .execute(
            &backend,
            QueryPlan {
                window: window_24h,
                ..plan(0, 0)
            },
        )
        .unwrap();
    let iterations = 40usize;
    let mut rust_samples = Vec::with_capacity(iterations);

    for i in 0..iterations {
        let write_ts = hot_from + i64::try_from(i % 60).unwrap() * minute;
        let write_batch = rich_batch(
            seq,
            write_ts,
            "gateway",
            devices[i % devices.len()].clone(),
            vec![198, 51, 0, u8::try_from(i % 200).unwrap()],
            4,
            6,
            FlowScope::Internet,
            Direction::Upload,
            512,
            256,
        );
        backend
            .append_batch(
                &write_batch,
                &[FlowAttribution {
                    application_id: format!("app-{}", i % 20),
                    domain: Some(format!("dom-{}.example", i % 80)),
                    ..FlowAttribution::default()
                }],
                write_batch.sent_at,
            )
            .unwrap();
        seq += 1;

        let t0 = Instant::now();
        rust_engine
            .execute(
                &backend,
                QueryPlan {
                    window: window_24h,
                    dimension: Dimension::Application,
                    ..plan(0, 0)
                },
            )
            .unwrap();
        rust_engine
            .execute_rollup(
                &backend,
                QueryPlan {
                    window: window_24h,
                    dimension: Dimension::Total,
                    limit: MAX_PAGE_END,
                    offset: 0,
                    tier: None,
                },
                RollupProjection {
                    chart_bucket_ms: Some(HOUR),
                    ..RollupProjection::default()
                },
            )
            .unwrap();
        rust_engine
            .execute_rollup_page(
                &backend,
                QueryPlan {
                    window: window_24h,
                    dimension: Dimension::Destination,
                    limit: 25,
                    offset: 0,
                    tier: None,
                },
                RollupProjection::default(),
            )
            .unwrap();
        rust_engine
            .execute_distinct_application_clients(&backend, window_24h)
            .unwrap();
        rust_samples.push(t0.elapsed());
    }

    rust_samples.sort_unstable();
    let p50_idx = (iterations * 50) / 100;
    let p95_idx = ((iterations * 95) / 100).min(iterations - 1);
    eprintln!(
        "24h continuous write query suite (4 queries/iter, n={iterations}): Rust P50={:.3}ms P95={:.3}ms",
        rust_samples[p50_idx].as_secs_f64() * 1000.0,
        rust_samples[p95_idx].as_secs_f64() * 1000.0,
    );
}

#[test]
fn rollup_chart_returns_every_group_when_the_page_limit_is_smaller() {
    let (_dir, mut backend) = setup();
    for index in 0..10_u8 {
        let mut batch = batch(u64::from(index) + 1, DAY, 10);
        batch.flows[0].remote_ip = vec![192, 0, 2, index + 1];
        batch.flows[0].remote_port = 4000 + u32::from(index);
        backend
            .append_agent_batch(&batch, &[FlowAttribution::default()], batch.sent_at)
            .unwrap();
    }
    let engine = QueryEngine::new(QueryLimits::default()).unwrap();
    let request = QueryPlan {
        dimension: Dimension::Destination,
        limit: 1,
        ..plan(DAY, DAY + HOUR)
    };
    let rows = engine
        .execute_rollup(&backend, request, RollupProjection::default())
        .unwrap()
        .rows;
    assert_eq!(
        rows.len(),
        10,
        "a chart rollup must aggregate every group, not stop at the page limit"
    );
}

#[test]
fn whole_part_rollup_summary_cache_serves_repeated_total_and_app_protocol_without_redecoding() {
    let (_dir, mut backend) = setup();
    for (seq, app) in [(1, "youtube"), (2, "github")] {
        let mut b = batch(seq, DAY, 100 * seq);
        b.flows[0].remote_port = 4000 + seq as u32;
        backend
            .append_agent_batch(
                &b,
                &[FlowAttribution {
                    application_id: app.into(),
                    ..Default::default()
                }],
                b.sent_at,
            )
            .unwrap();
    }
    backend
        .maintain_traffic(u64::try_from(3 * DAY).unwrap(), POLICY)
        .unwrap();

    let engine = QueryEngine::new(QueryLimits::default()).unwrap();
    for dimension in [Dimension::ApplicationProtocol, Dimension::Total] {
        let request = QueryPlan {
            window: TimeWindow {
                from_ms: 0,
                to_ms: i64::MAX,
            },
            tier: None,
            dimension,
            limit: MAX_PAGE_END,
            offset: 0,
        };
        rust_exec::RUST_DECODED_ROW_GROUPS.set(0);
        let first = engine
            .execute_rollup(&backend, request, RollupProjection::default())
            .unwrap();
        assert!(
            rust_exec::RUST_DECODED_ROW_GROUPS.get() > 0,
            "first query populates the part summary cache"
        );

        rust_exec::RUST_DECODED_ROW_GROUPS.set(0);
        let second = engine
            .execute_rollup(&backend, request, RollupProjection::default())
            .unwrap();
        assert_eq!(
            rust_exec::RUST_DECODED_ROW_GROUPS.get(),
            0,
            "repeated unfiltered {dimension:?} rollup must hit the whole-part summary cache"
        );
        assert_eq!(first.rows.len(), second.rows.len());
        assert_eq!(
            first
                .rows
                .iter()
                .map(|r| r.traffic.upload_bytes)
                .sum::<u64>(),
            second
                .rows
                .iter()
                .map(|r| r.traffic.upload_bytes)
                .sum::<u64>(),
        );
    }
}
