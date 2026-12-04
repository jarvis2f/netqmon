//! HG-9 compares the routed Rust query path with facts derived from the F1–F9 oracle.

use std::collections::BTreeSet;
use std::net::IpAddr;

use netqmon_protocol::v1::{Direction, FlowLifecycle, FlowScope};
use netqmon_storage::engine::{
    ApplicationId, CategoryId, DeviceId, DictionaryKind, DomainId, FlowSessionFact, FlowSessionKey,
    GatewayId, IpVersion, OrganizationId, ProtocolId, RemoteIpId, Tier, TrafficEngine, TrafficFact,
};
use netqmon_storage::query::{Dimension, FactKey, FactRow, MAX_PAGE_ROWS, QueryPlan, TimeWindow};

use crate::equivalence_harness::EquivalenceHarness;
use crate::fixtures::all_fixtures;
use crate::gates::{GateCheckReport, GateStatus};
use crate::harness::OracleHarness;
use crate::model::{
    DAY_MS, HOUR_MS, MINUTE_MS, OracleEvent, OracleMismatch, OracleModel, OracleRetentionPolicy,
};
use crate::store::{self, FactDimension, InMemoryStore, TrafficStore};

const GATE: &str = "HG-9";
const DIMENSIONS: &[(Dimension, FactDimension)] = &[
    (Dimension::Total, FactDimension::Total),
    (Dimension::Gateway, FactDimension::Gateway),
    (Dimension::Scope, FactDimension::Scope),
    (Dimension::Direction, FactDimension::Direction),
    (
        Dimension::TransportProtocol,
        FactDimension::TransportProtocol,
    ),
    (Dimension::IpVersion, FactDimension::IpVersion),
    (Dimension::Device, FactDimension::Device),
    (Dimension::Application, FactDimension::Application),
    (Dimension::Category, FactDimension::Category),
    (Dimension::Organization, FactDimension::Organization),
    (Dimension::Protocol, FactDimension::Protocol),
    (
        Dimension::ApplicationProtocol,
        FactDimension::ApplicationProtocol,
    ),
    (Dimension::Domain, FactDimension::Domain),
    (Dimension::Destination, FactDimension::Destination),
];

pub(super) fn check() -> GateCheckReport {
    let mut mismatches = Vec::new();
    let mut details = Vec::new();
    for scenario in all_fixtures() {
        let oracle = OracleModel::evaluate(&scenario);
        let mut harness = EquivalenceHarness::new(scenario.use_disk_storage);
        harness.replay_scenario(&scenario);
        let (reference, hours, days) = reference_store(&oracle, harness.backend());
        let start = *days.first().expect("fixture has traffic");
        let end = days.last().unwrap() + DAY_MS as i64;
        let whole = TimeWindow {
            from_ms: start,
            to_ms: end,
        };
        compare(
            &harness,
            &reference,
            whole,
            scenario.name,
            "fixture",
            &mut mismatches,
        );
        for from_ms in hours {
            let window = TimeWindow {
                from_ms,
                to_ms: from_ms + HOUR_MS as i64,
            };
            compare(
                &harness,
                &reference,
                window,
                scenario.name,
                "fixture hour",
                &mut mismatches,
            );
        }

        // Move every fixture contribution into the Day tier and reopen the engine.
        // The reference retains minute facts and queries the same aligned windows.
        harness.apply_event(&OracleEvent::RunRetention {
            now_ms: u64::try_from(end).unwrap() + 2 * DAY_MS,
            policy: OracleRetentionPolicy {
                minute_days: 1,
                hour_days: 2,
                day_days: 0,
                ..OracleRetentionPolicy::default()
            },
        });
        harness.apply_event(&OracleEvent::SimulateCrashRestart);
        let parts = compare(
            &harness,
            &reference,
            whole,
            scenario.name,
            "sealed",
            &mut mismatches,
        );
        for from_ms in days {
            let window = TimeWindow {
                from_ms,
                to_ms: from_ms + DAY_MS as i64,
            };
            compare(
                &harness,
                &reference,
                window,
                scenario.name,
                "sealed day",
                &mut mismatches,
            );
        }
        details.push(format!(
            "{}={}B/{parts} parts",
            scenario.id,
            oracle.total_counters().total_bytes()
        ));
    }

    GateCheckReport {
        gate: GATE,
        subcheck: "rust_parquet_vs_in_memory_oracle_parity",
        fixture: "F1..F9",
        status: if mismatches.is_empty() {
            GateStatus::Pass
        } else {
            GateStatus::Fail
        },
        summary: format!(
            "Rust Parquet vs InMemoryStore, 14 dimensions and unique sessions: {}",
            details.join(", ")
        ),
        mismatches,
    }
}

fn decode_ip(bytes: &[u8]) -> IpAddr {
    if let Ok(v4) = <[u8; 4]>::try_from(bytes) {
        IpAddr::from(v4)
    } else {
        IpAddr::from(<[u8; 16]>::try_from(bytes).expect("fixture IPv6"))
    }
}

fn reference_store(
    oracle: &OracleModel,
    backend: &TrafficEngine,
) -> (InMemoryStore, BTreeSet<i64>, BTreeSet<i64>) {
    let mut reference = InMemoryStore::default();
    let mut hours = BTreeSet::new();
    let mut days = BTreeSet::new();
    // The engine supplies the numeric encoding of expected labels. All
    // attribution, identity, event times, and counters come from the oracle.
    let id = |kind, name: &str| {
        backend
            .dictionary_id(kind, name)
            .unwrap_or_else(|| panic!("missing {kind:?} value {name:?}"))
    };
    for session in oracle
        .sessions
        .values()
        .filter(|s| s.non_zero_delta_count > 0)
    {
        let key = &session.key;
        let attr = &session.final_attribution;
        let gateway_id = GatewayId(id(DictionaryKind::Gateway, &key.gateway_id));
        let application_id = ApplicationId(id(DictionaryKind::Application, &attr.application_id));
        let category_id = CategoryId(id(DictionaryKind::Category, &attr.category_id));
        let organization_id =
            OrganizationId(id(DictionaryKind::Organization, &attr.organization_id));
        let protocol_id = ProtocolId(id(DictionaryKind::Protocol, &attr.protocol_id));
        let domain_id = DomainId(
            attr.domain
                .as_deref()
                .map_or(0, |domain| id(DictionaryKind::Domain, domain)),
        );
        let device_id = if oracle
            .known_devices
            .contains_key(&(key.gateway_id.clone(), session.client_mac.clone()))
        {
            backend
                .device_id(&key.gateway_id, &session.client_mac)
                .expect("observed fixture device")
        } else {
            DeviceId::UNIDENTIFIED
        };
        let ip_version = match key.ip_version {
            4 => IpVersion::V4,
            6 => IpVersion::V6,
            other => panic!("unexpected fixture IP version {other}"),
        };
        let direction = Direction::try_from(key.direction as i32).unwrap();
        let scope = FlowScope::try_from(session.scope as i32).unwrap();
        let protocol = u8::try_from(key.protocol).unwrap();
        let remote_ip = decode_ip(&key.remote_ip);
        let remote_ip_id = RemoteIpId(id(DictionaryKind::RemoteIp, &remote_ip.to_string()));
        for delta in session.contributions.iter().filter(|d| d.has_traffic) {
            let event_ms = i64::try_from(delta.event_time_ms).unwrap();
            let floor = |width| event_ms - event_ms.rem_euclid(width);
            hours.insert(floor(HOUR_MS as i64));
            days.insert(floor(DAY_MS as i64));
            reference
                .append_facts(&[TrafficFact {
                    gateway_id,
                    scope,
                    direction,
                    protocol,
                    ip_version,
                    device_id,
                    application_id,
                    category_id,
                    organization_id,
                    protocol_id,
                    domain_id,
                    remote_ip_id,
                    upload_bytes: delta.upload_bytes,
                    download_bytes: delta.download_bytes,
                    packets: delta.packets,
                    flow_count: 1,
                    bucket_start_ms: floor(MINUTE_MS as i64),
                    bucket_ms: MINUTE_MS as i32,
                }])
                .expect("append fixture fact to reference store");
        }

        reference
            .append_sessions(&[FlowSessionFact {
                key: FlowSessionKey {
                    gateway_id,
                    ip_version,
                    protocol,
                    client_ip: decode_ip(&key.client_ip),
                    client_port: u16::try_from(key.client_port).unwrap(),
                    remote_ip,
                    remote_port: u16::try_from(key.remote_port).unwrap(),
                    direction,
                    started_at_ms: key.started_at,
                },
                policy_flow: None,
                scope,
                last_seen_at_ms: session.last_seen_at,
                ended_at_ms: session.ended_at,
                lifecycle: if session.ended_at.is_some() {
                    FlowLifecycle::Ended
                } else {
                    FlowLifecycle::Active
                },
                device_id,
                application_id,
                category_id,
                organization_id,
                protocol_id,
                domain_id,
                upload_bytes: u64::try_from(session.upload_bytes).unwrap(),
                download_bytes: u64::try_from(session.download_bytes).unwrap(),
                packets: u64::try_from(session.packets).unwrap(),
                revision: 1,
            }])
            .expect("append fixture session to reference store");
    }
    (reference, hours, days)
}

fn compare(
    harness: &EquivalenceHarness,
    reference: &InMemoryStore,
    window: TimeWindow,
    fixture: &'static str,
    phase: &str,
    mismatches: &mut Vec<OracleMismatch>,
) -> usize {
    let mut check = |dimension: &str, expected: String, actual: String| {
        mismatches.push(OracleMismatch {
            gate: GATE,
            fixture,
            dimension: format!("{phase} {window:?} {dimension}"),
            expected,
            actual,
            hint: "Compare the Rust query path with independent F1–F9 facts in InMemoryStore"
                .into(),
        });
    };
    let expected_window = store::TimeWindow {
        from_ms: window.from_ms,
        to_ms: window.to_ms,
    };
    let backend = harness.backend();
    let mut sealed_parts = 0;
    for &(dimension, reference_dimension) in DIMENSIONS {
        let result = harness
            .query_engine()
            .execute(
                backend,
                QueryPlan {
                    window,
                    tier: None,
                    dimension,
                    limit: MAX_PAGE_ROWS,
                    offset: 0,
                },
            )
            .unwrap_or_else(|error| panic!("{fixture} {phase} {window:?} {dimension:?}: {error}"));
        if phase.starts_with("sealed") {
            let parts = result.pruning.selected_parts;
            if parts == 0
                || result.scanned_bytes == 0
                || result
                    .pruning
                    .tiers
                    .iter()
                    .any(|slice| slice.tier != Tier::Day)
            {
                check(
                    &format!("{dimension:?} Parquet scan"),
                    "a non-empty Parquet scan in the Day tier".into(),
                    format!(
                        "{parts} parts, {} bytes, {:?}",
                        result.scanned_bytes, result.pruning.tiers
                    ),
                );
            }
            sealed_parts = parts;
        }
        let expected = reference
            .query_facts(expected_window, reference_dimension)
            .expect("query reference facts")
            .into_iter()
            .map(query_row)
            .collect::<Vec<_>>();
        // Exact ordered rows include the Top-K ranking and guard against
        // preserving global totals while shifting counters between groups.
        if expected != result.rows {
            let first = expected
                .iter()
                .zip(&result.rows)
                .position(|(left, right)| left != right)
                .unwrap_or_else(|| expected.len().min(result.rows.len()));
            let describe = |rows: &[FactRow]| {
                format!("{} rows; row {first} = {:?}", rows.len(), rows.get(first))
            };
            check(
                &format!("{dimension:?}"),
                describe(&expected),
                describe(&result.rows),
            );
        }
    }
    let expected = reference
        .unique_session_count(expected_window)
        .expect("count reference sessions");
    let actual = backend
        .unique_session_count(window)
        .expect("count traffic sessions");
    if expected != actual {
        check("unique sessions", expected.to_string(), actual.to_string());
    }
    sealed_parts
}

fn query_row(row: store::FactRow) -> FactRow {
    use store::FactKey as Key;
    let key = match row.key {
        Key::Total => FactKey::Total,
        Key::Gateway(id) => FactKey::Gateway(id),
        Key::Scope(scope) => FactKey::Scope(scope),
        Key::Direction(direction) => FactKey::Direction(direction),
        Key::TransportProtocol(protocol) => FactKey::TransportProtocol(protocol),
        Key::IpVersion(version) => FactKey::IpVersion(version),
        Key::Device(id) => FactKey::Device(id),
        Key::Application(id) => FactKey::Application(id),
        Key::Category(id) => FactKey::Category(id),
        Key::Organization(id) => FactKey::Organization(id),
        Key::Protocol(id) => FactKey::Protocol(id),
        Key::ApplicationProtocol(app, proto) => FactKey::ApplicationProtocol(app, proto),
        Key::Domain(id) => FactKey::Domain(id),
        Key::Destination(id) => FactKey::Destination(id),
    };
    FactRow {
        key,
        upload_bytes: row.upload_bytes,
        download_bytes: row.download_bytes,
        packets: row.packets,
        flow_count: row.flow_count,
    }
}
