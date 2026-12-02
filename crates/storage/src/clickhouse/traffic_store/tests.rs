use std::cell::RefCell;
use std::collections::VecDeque;

use netqmon_protocol::v1::FlowLifecycle;

use super::*;

const WINDOW: TimeWindow = TimeWindow {
    from_ms: 60_000,
    to_ms: 120_000,
};

type Query = (String, Vec<(String, Value)>);
type Insert = (String, Vec<Value>);

#[derive(Default)]
struct Fake {
    queries: RefCell<Vec<Query>>,
    inserts: RefCell<Vec<Insert>>,
    responses: RefCell<VecDeque<Vec<Value>>>,
}

impl Fake {
    fn respond(&self, rows: Vec<Value>) {
        self.responses.borrow_mut().push_back(rows);
    }
}

impl ClickHouseExecutor for Fake {
    fn query(&self, sql: &str, parameters: &[(&str, Value)]) -> Result<Vec<Value>, ExecutionError> {
        self.queries.borrow_mut().push((
            sql.to_owned(),
            parameters
                .iter()
                .map(|(name, value)| ((*name).to_owned(), value.clone()))
                .collect(),
        ));
        Ok(self
            .responses
            .borrow_mut()
            .pop_front()
            .expect("unexpected query"))
    }

    fn insert(&self, sql: &str, rows: &[Value]) -> Result<(), ExecutionError> {
        self.inserts
            .borrow_mut()
            .push((sql.to_owned(), rows.to_vec()));
        Ok(())
    }
}

fn fact() -> TrafficFact {
    TrafficFact {
        gateway_id: GatewayId(1),
        scope: FlowScope::Internet,
        direction: Direction::Upload,
        protocol: 6,
        ip_version: IpVersion::V4,
        device_id: DeviceId(2),
        application_id: ApplicationId(3),
        category_id: CategoryId(4),
        organization_id: OrganizationId(5),
        protocol_id: ProtocolId(6),
        domain_id: DomainId(7),
        remote_ip_id: RemoteIpId(8),
        upload_bytes: 7,
        download_bytes: 5,
        packets: 3,
        flow_count: 2,
        bucket_start_ms: WINDOW.from_ms,
        bucket_ms: 60_000,
    }
}

fn session() -> FlowSessionFact {
    let fact = fact();
    FlowSessionFact {
        key: FlowSessionKey {
            gateway_id: fact.gateway_id,
            ip_version: fact.ip_version,
            protocol: fact.protocol,
            client_ip: "192.0.2.10".parse().unwrap(),
            client_port: 12_345,
            remote_ip: "198.51.100.20".parse().unwrap(),
            remote_port: 443,
            direction: fact.direction,
            started_at_ms: 60_000,
        },
        policy_flow: Some(PolicyFlowRef {
            boot_id: BootId(21),
            flow_id: PolicyFlowId(22),
        }),
        scope: fact.scope,
        last_seen_at_ms: 120_000,
        ended_at_ms: None,
        lifecycle: FlowLifecycle::Active,
        device_id: fact.device_id,
        application_id: fact.application_id,
        category_id: fact.category_id,
        organization_id: fact.organization_id,
        protocol_id: fact.protocol_id,
        domain_id: fact.domain_id,
        upload_bytes: fact.upload_bytes,
        download_bytes: fact.download_bytes,
        packets: fact.packets,
        revision: 2,
    }
}

fn row(id: u64, sub: u64) -> Value {
    json!({
        "key_id": id.to_string(), "sub_id": sub, "upload_bytes": "7",
        "download_bytes": 5, "packets": "3", "flow_count": "2",
    })
}

#[test]
fn fact_query_binds_bounds_and_page() {
    let store = ClickHouseStore::new(Fake::default());
    store.executor.respond(vec![json!({"incompatible": 0})]);
    store.executor.respond(vec![row(3, 6)]);
    let rows = store
        .query_plan(QueryPlan {
            window: TimeWindow {
                from_ms: -1_234_567,
                to_ms: 7_654_321,
            },
            dimension: FactDimension::ApplicationProtocol,
            tier: Some(Tier::Hour),
            limit: 17,
            offset: 39,
        })
        .unwrap();
    assert_eq!(
        rows[0].key,
        FactKey::ApplicationProtocol(ApplicationId(3), ProtocolId(6))
    );

    let queries = store.executor.queries.borrow();
    let (sql, bindings) = &queries[1];
    for placeholder in [
        "{from_ms:Int64}",
        "{to_ms:Int64}",
        "{page_limit:UInt32}",
        "{page_offset:UInt32}",
    ] {
        assert!(sql.contains(placeholder), "{sql}");
    }
    for literal in ["-1234567", "7654321", "LIMIT 17", "OFFSET 39"] {
        assert!(!sql.contains(literal), "{sql}");
    }
    assert_eq!(
        bindings
            .iter()
            .map(|(name, value)| (name.as_str(), value.clone()))
            .collect::<Vec<_>>(),
        [
            ("from_ms", json!(-1_234_567)),
            ("to_ms", json!(7_654_321)),
            ("page_limit", json!(17)),
            ("page_offset", json!(39))
        ],
    );
    assert!(sql.contains("ORDER BY up + down DESC, key_id, sub_id"));
}

#[test]
fn fact_query_maps_rows_and_detects_overflow() {
    let store = ClickHouseStore::new(Fake::default());
    store.executor.respond(vec![row(u64::MAX, 0)]);
    assert_eq!(
        store.query_facts(WINDOW, FactDimension::Gateway).unwrap(),
        vec![FactRow {
            key: FactKey::Gateway(GatewayId(u64::MAX)),
            upload_bytes: 7,
            download_bytes: 5,
            packets: 3,
            flow_count: 2,
        }],
    );
    let mut overflow = row(1, 0);
    overflow["upload_bytes"] = json!("18446744073709551616");
    store.executor.respond(vec![overflow]);
    assert!(matches!(
        store.query_facts(WINDOW, FactDimension::Total),
        Err(StoreError::CounterOverflow),
    ));

    store.executor.respond(vec![row(5, 0)]);
    assert!(matches!(
        store.query_facts(WINDOW, FactDimension::IpVersion),
        Err(StoreError::Backend(_)),
    ));
}

#[test]
fn append_facts_ignores_zero_traffic_and_preserves_delta_count() {
    let mut store = ClickHouseStore::new(Fake::default());
    let bytes = fact();
    let lifecycle = TrafficFact {
        upload_bytes: 0,
        download_bytes: 0,
        packets: 0,
        flow_count: 100,
        ..bytes.clone()
    };
    let packet_only = TrafficFact {
        packets: 4,
        flow_count: 1,
        ..lifecycle.clone()
    };
    store
        .append_facts(&[lifecycle.clone(), bytes.clone(), packet_only])
        .unwrap();
    store.append_facts(&[lifecycle]).unwrap();
    store.flush().unwrap();
    store.flush().unwrap();
    let inserts = store.executor.inserts.borrow();
    let [(sql, rows)] = inserts.as_slice() else {
        panic!("expected a single batch");
    };
    assert_eq!(sql, INSERT_FACTS);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["flow_count"], 2);
    assert_eq!(rows[1]["flow_count"], 1);
    assert_eq!(rows[1]["packets"], 4);
}

#[test]
fn application_and_protocol_keys_are_orthogonal() {
    // The caller's application dictionary maps 3 to unknown and 9 to a
    // literal protocol:tls label. The separate protocol dictionary maps 6 to TLS.
    let plain_unknown = fact();
    let classified_protocol = TrafficFact {
        protocol_id: ProtocolId(6),
        ..plain_unknown.clone()
    };
    let plain_unknown = TrafficFact {
        protocol_id: ProtocolId(0),
        ..plain_unknown
    };
    let protocol_label = TrafficFact {
        application_id: ApplicationId(9),
        ..classified_protocol.clone()
    };
    let mut store = ClickHouseStore::new(Fake::default());
    store
        .append_facts(&[plain_unknown, classified_protocol, protocol_label])
        .unwrap();
    let inserts = store.executor.inserts.borrow();
    let rows = &inserts[0].1;
    assert_eq!(
        rows.iter()
            .map(|row| (&row["application_id"], &row["protocol_id"]))
            .collect::<Vec<_>>(),
        [
            (&json!(3), &json!(0)),
            (&json!(3), &json!(6)),
            (&json!(9), &json!(6))
        ],
    );

    store
        .executor
        .respond(vec![row(3, 0), row(3, 6), row(9, 6)]);
    let keys: Vec<_> = store
        .query_facts(WINDOW, FactDimension::ApplicationProtocol)
        .unwrap()
        .into_iter()
        .map(|row| row.key)
        .collect();
    assert_eq!(
        keys,
        [
            FactKey::ApplicationProtocol(ApplicationId(3), ProtocolId(0)),
            FactKey::ApplicationProtocol(ApplicationId(3), ProtocolId(6)),
            FactKey::ApplicationProtocol(ApplicationId(9), ProtocolId(6)),
        ],
    );
    store.executor.respond(vec![]);
    store
        .query_facts(WINDOW, FactDimension::Application)
        .unwrap();
    store.executor.respond(vec![]);
    store.query_facts(WINDOW, FactDimension::Protocol).unwrap();
    let queries = store.executor.queries.borrow();
    assert!(
        queries[0]
            .0
            .contains("application_id AS key_id, protocol_id AS sub_id")
    );
    assert!(
        queries[1]
            .0
            .contains("application_id AS key_id, toUInt64(0) AS sub_id")
    );
    assert!(
        queries[2]
            .0
            .contains("protocol_id AS key_id, toUInt64(0) AS sub_id")
    );
}

#[test]
fn windows_bind_inclusive_start_and_exclusive_end() {
    let store = ClickHouseStore::new(Fake::default());
    assert!(
        store
            .query_facts(
                TimeWindow {
                    from_ms: 5,
                    to_ms: 5
                },
                FactDimension::Total
            )
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store
            .unique_session_count(TimeWindow {
                from_ms: -5,
                to_ms: 0
            })
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .unique_session_count(TimeWindow {
                from_ms: 5,
                to_ms: 4
            })
            .unwrap(),
        0
    );
    assert!(store.executor.queries.borrow().is_empty());

    store.executor.respond(vec![]);
    store.query_facts(WINDOW, FactDimension::Total).unwrap();
    store.executor.respond(vec![json!({"session_count": "1"})]);
    assert_eq!(store.unique_session_count(WINDOW).unwrap(), 1);
    let queries = store.executor.queries.borrow();
    assert!(
        queries[0]
            .0
            .contains("bucket_start_ms >= {from_ms:Int64} AND bucket_start_ms < {to_ms:Int64}")
    );
    assert!(queries[1].0.contains("started_at_ms < {to_ms:UInt64}"));
    assert!(
        queries[1]
            .0
            .contains("HAVING snapshot.1 >= {from_ms:UInt64}")
    );
    assert_eq!(queries[0].1, queries[1].1);
}

#[test]
fn session_writes_keep_highest_revision_per_gateway_tuple_and_start() {
    let first = session();
    let old = FlowSessionFact {
        revision: 1,
        ..first.clone()
    };
    let latest = FlowSessionFact {
        revision: 3,
        upload_bytes: 10,
        ..first.clone()
    };
    let equal = FlowSessionFact {
        upload_bytes: 99,
        ..latest.clone()
    };
    let other_gateway = FlowSessionFact {
        key: FlowSessionKey {
            gateway_id: GatewayId(22),
            ..first.key
        },
        ..first.clone()
    };
    let reused_tuple = FlowSessionFact {
        key: FlowSessionKey {
            started_at_ms: 70_000,
            ..first.key
        },
        ..first.clone()
    };
    let mut store = ClickHouseStore::new(Fake::default());
    store.executor.respond(vec![
        json!({"session_key": session_key(first.key), "latest_revision": "2"}),
    ]);
    store
        .append_sessions(&[
            old.clone(),
            first,
            latest.clone(),
            equal.clone(),
            other_gateway,
            reused_tuple,
        ])
        .unwrap();
    store.executor.respond(vec![
        json!({"session_key": session_key(latest.key), "latest_revision": "3"}),
    ]);
    store.append_sessions(&[equal, old]).unwrap();
    store.executor.respond(vec![json!({"session_count": "3"})]);
    assert_eq!(store.unique_session_count(WINDOW).unwrap(), 3);

    let inserts = store.executor.inserts.borrow();
    let [(sql, rows)] = inserts.as_slice() else {
        panic!("expected a single batch");
    };
    assert_eq!(sql, INSERT_SESSIONS);
    assert_eq!(rows.len(), 3);
    let first = rows
        .iter()
        .find(|row| row["session_key"] == session_key(latest.key))
        .unwrap();
    assert_eq!(first["revision"], 3);
    assert_eq!(first["upload_bytes"], 10);
    assert_eq!(first["policy_boot_id"], 21);
    let queries = store.executor.queries.borrow();
    assert!(queries[0].0.contains("{keys:Array(String)}"));
    assert!(!queries[0].0.contains("192.0.2.10"));
    assert_eq!(queries[0].1[0].1.as_array().unwrap().len(), 3);
    assert!(queries[2].0.contains(
        "argMax(tuple(last_seen_at_ms, upload_bytes, download_bytes, packets), revision)"
    ));
    assert!(queries[2].0.contains("GROUP BY session_key"));
    assert!(
        queries[2]
            .0
            .contains("snapshot.2 > 0 OR snapshot.3 > 0 OR snapshot.4 > 0")
    );
}

#[test]
fn query_plan_rejects_partial_or_disallowed_coarse_buckets() {
    let store = ClickHouseStore::new(Fake::default());
    let plan = QueryPlan {
        window: TimeWindow {
            from_ms: 5,
            to_ms: 3_600_000,
        },
        tier: Some(Tier::Minute),
        dimension: FactDimension::Total,
        limit: 1,
        offset: 0,
    };
    store.executor.respond(vec![json!({"incompatible": 1})]);
    assert!(matches!(
        store.query_plan(plan),
        Err(StoreError::Backend(_))
    ));
    assert!(matches!(
        store.query_plan(QueryPlan {
            offset: u32::MAX,
            ..plan
        }),
        Err(StoreError::Backend(_))
    ));
    assert!(
        store
            .query_plan(QueryPlan { limit: 0, ..plan })
            .unwrap()
            .is_empty()
    );
    let queries = store.executor.queries.borrow();
    assert_eq!(queries.len(), 1);
    assert!(queries[0].0.contains("bucket_ms > {max_width_ms:Int32}"));
    assert!(queries[0].0.contains(
        "bucket_start_ms < {from_ms:Int64} OR toInt128(bucket_start_ms) + bucket_ms > {to_ms:Int64}"
    ));
    assert_eq!(queries[0].1[2], ("max_width_ms".into(), json!(60_000)));
}

#[test]
fn invalid_bucket_aborts_the_full_fact_append() {
    let valid = fact();
    let invalid = TrafficFact {
        bucket_start_ms: WINDOW.from_ms + 1,
        ..valid.clone()
    };
    let mut store = ClickHouseStore::new(Fake::default());
    assert!(matches!(
        store.append_facts(&[valid, invalid]),
        Err(StoreError::InvalidBucket { .. }),
    ));
    assert!(store.executor.inserts.borrow().is_empty());
}
