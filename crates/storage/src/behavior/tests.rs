use super::*;
use crate::engine::{FlowSessionKey, IpVersion, session_id_string};

#[test]
fn window_rejects_invalid_bounds_including_json() {
    use BehaviorReasonCode::{InvalidWindow, UnalignedWindow};

    for (from, to, error) in [
        (-60_000, 0, InvalidWindow),
        (60_000, 60_000, InvalidWindow),
        (120_000, 60_000, InvalidWindow),
        (1, 60_000, UnalignedWindow),
        (0, 60_001, UnalignedWindow),
    ] {
        assert_eq!(BehaviorWindow::new(from, to), Err(error));
        let json = serde_json::json!({"from_ms": from, "to_ms": to});
        assert!(serde_json::from_value::<BehaviorWindow>(json).is_err());
    }
}

#[test]
fn whole_minutes_are_half_open_across_midnight() {
    let midnight = 86_400_000;
    for minutes in [5, 10, 30] {
        let from = midnight - MINUTE_MS;
        let to = from + minutes * MINUTE_MS;
        let window = BehaviorWindow::new(from, to).unwrap();
        assert_eq!((window.from_ms(), window.to_ms()), (from, to));
        assert_eq!(window.duration_ms(), minutes * MINUTE_MS);
        assert_eq!(window.minute_count(), minutes);
        assert!(!window.contains(from - 1));
        assert!(window.contains_minute(from));
        assert!(window.contains_minute(midnight));
        assert!(window.contains(to - 1));
        assert!(!window.contains_minute(to - 1));
        assert!(!window.contains(to));
        assert!(!window.contains_minute(to));
    }
}

#[test]
fn mapped_addresses_group_with_ipv4_even_on_deserialization() {
    let ip = "192.0.2.1".parse::<IpAddr>().unwrap();
    let mapped = "::ffff:192.0.2.1".parse::<IpAddr>().unwrap();
    let v6 = "2001:db8::1".parse::<IpAddr>().unwrap();
    assert_eq!(CanonicalIp::from(mapped), CanonicalIp::from(ip));
    assert_eq!(CanonicalIp::from(v6).get(), v6);
    let key: PortGroupKey = serde_json::from_value(serde_json::json!({
        "gateway_id": 1, "device_id": 2, "scope": "internet",
        "client_ip": mapped, "protocol": 6, "client_port": 0
    }))
    .unwrap();
    assert_eq!(key.client_ip.get(), ip);
    assert_eq!(key.client_port, 0);
    assert_eq!(serde_json::to_value(key).unwrap()["client_ip"], "192.0.2.1");
    assert_ne!(
        key,
        PortGroupKey {
            gateway_id: GatewayId(2),
            ..key
        }
    );
}

#[test]
fn input_preserves_directed_identity_and_accounted_bytes() {
    let key = FlowSessionKey {
        gateway_id: GatewayId(1),
        ip_version: IpVersion::V6,
        protocol: 6,
        client_ip: "::ffff:192.0.2.1".parse().unwrap(),
        client_port: 0,
        remote_ip: "2001:db8::1".parse().unwrap(),
        remote_port: 443,
        direction: Direction::Unspecified,
        started_at_ms: 1,
    };
    let row = FeatureInput {
        window_minute_ms: 0,
        gateway_id: key.gateway_id,
        device_id: DeviceId(2),
        scope: BehaviorScope::Internet,
        session_id: session_id_string(&key, "fixture"),
        client_ip: key.client_ip.into(),
        client_port: key.client_port,
        remote_ip: key.remote_ip.into(),
        remote_port: key.remote_port,
        protocol: key.protocol,
        direction: key.direction,
        started_at_ms: key.started_at_ms,
        upload_bytes: 128,
        download_bytes: 0,
        application_id: ApplicationId(3),
        is_unknown: true,
    };
    let json = serde_json::to_string(&row).unwrap();
    let decoded: BehaviorContribRecord = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, row);
    assert!(decoded.client_ip.get().is_ipv4());
    assert_eq!(decoded.session_id, session_id_string(&key, "fixture"));
}

// Synthetic device summary for the single directed input above.
const ORACLE_LINE: &str = concat!(
    r#"{"window":{"from_ms":0,"to_ms":600000},"#,
    r#""group":{"kind":"device","gateway_id":1,"device_id":2,"scope":"internet"},"#,
    r#""coverage":{"basis":"contribution_minute","requested_from_ms":0,"requested_to_ms":600000,"#,
    r#""effective_from_ms":0,"effective_to_ms":600000,"retained_from_ms":0,"#,
    r#""retention_clipped":false,"history_unconfirmed":false,"scan_partial":false,"#,
    r#""detail_loss":{"known":true,"rows":0,"bytes":0,"first_ms":null,"last_ms":null,"#,
    r#""since_ms":0,"overlaps_window":false},"completeness":"complete","reason_codes":[]},"#,
    r#""features":{"upload_bytes":128,"download_bytes":0,"active_upload_minutes":0,"#,
    r#""active_download_minutes":0,"distinct_remote_ips":1,"distinct_remote_ports":1,"#,
    r#""unique_sessions":1,"bidirectional_peers":0,"top10_peer_upload_bytes":128,"#,
    r#""unknown_bytes":128},"rules":{"sustained_upload":{"rule_version":"synthetic-v1","hit":false}}}"#,
);

#[test]
fn oracle_line_round_trips_byte_for_byte() {
    let record: BehaviorJsonlRecord = serde_json::from_str(ORACLE_LINE).unwrap();
    assert_eq!(record.window.minute_count(), 10);
    assert_eq!(record.features.upload_bytes, 128);
    assert!(!record.rules[&BehaviorRuleId::SustainedUpload].hit);
    assert_eq!(serde_json::to_string(&record).unwrap(), ORACLE_LINE);
}

#[test]
fn partial_coverage_preserves_loss_and_orders_reasons() {
    use BehaviorReasonCode::{BudgetRowsExceeded, DetailLossOverlap};

    let mut coverage = serde_json::from_str::<BehaviorJsonlRecord>(ORACLE_LINE)
        .unwrap()
        .coverage;
    coverage.completeness = BehaviorCompleteness::Partial;
    coverage.scan_partial = true;
    coverage.detail_loss = BehaviorDetailLoss {
        rows: 1,
        bytes: 128,
        first_ms: Some(0),
        last_ms: Some(1),
        overlaps_window: true,
        ..coverage.detail_loss
    };
    coverage.reason_codes = BTreeSet::from([BudgetRowsExceeded, DetailLossOverlap]);
    let json = serde_json::to_value(&coverage).unwrap();
    assert_eq!(
        json["reason_codes"],
        serde_json::json!(["detail_loss_overlap", "budget_rows_exceeded"])
    );
    assert_eq!(
        serde_json::from_value::<BehaviorCoverage>(json).unwrap(),
        coverage
    );
}

#[test]
fn default_budget_bounds_each_resource() {
    let budget = BehaviorBudget::default();
    assert_eq!(budget.max_rows, 50_000);
    assert_eq!(budget.max_memory_bytes, 16_777_216);
    assert_eq!(budget.max_wall_time_ms, 200);
    assert_eq!(budget.max_candidates, 32);
    assert_eq!(budget.max_groups, 1_024);
    assert_eq!(budget.max_peers, 50_000);
}

#[test]
fn port_candidate_prefilter_and_selective_port_tracking_preserve_device_verdicts() {
    use crate::behavior::rules::{
        BehaviorEvaluator, BehaviorRuleConfig, DEFAULT_MULTI_PEER_MIN_UPLOAD_BYTES,
        complete_coverage, is_port_candidate_for_multi_peer,
    };

    let config = BehaviorRuleConfig::default();
    assert!(!is_port_candidate_for_multi_peer(
        DEFAULT_MULTI_PEER_MIN_UPLOAD_BYTES - 1,
        &config
    ));
    assert!(is_port_candidate_for_multi_peer(
        DEFAULT_MULTI_PEER_MIN_UPLOAD_BYTES,
        &config
    ));

    let window = BehaviorWindow::new(0, 600_000).unwrap();
    let mut evaluator = BehaviorEvaluator::new(
        window,
        complete_coverage(window),
        BehaviorBudget::default(),
        config,
    );
    for minute in 0..10_i64 {
        for idx in 0..150_u16 {
            let key = FlowSessionKey {
                gateway_id: GatewayId(1),
                ip_version: IpVersion::V4,
                protocol: 6,
                client_ip: "192.0.2.1".parse().unwrap(),
                client_port: 10_000 + minute as u16 * 150 + idx,
                remote_ip: "198.51.100.1".parse().unwrap(),
                remote_port: 443,
                direction: Direction::Download,
                started_at_ms: (minute * 60_000) as u64 + u64::from(idx),
            };
            let input = FeatureInput {
                window_minute_ms: minute * 60_000,
                gateway_id: key.gateway_id,
                device_id: DeviceId(1),
                scope: BehaviorScope::Internet,
                session_id: session_id_string(&key, "fixture"),
                client_ip: key.client_ip.into(),
                client_port: key.client_port,
                remote_ip: key.remote_ip.into(),
                remote_port: key.remote_port,
                protocol: key.protocol,
                direction: key.direction,
                started_at_ms: key.started_at_ms,
                upload_bytes: 0,
                download_bytes: 60_000,
                application_id: ApplicationId(1),
                is_unknown: false,
            };
            evaluator.push_with_port_tracking(&input, false);
        }
    }
    let output = evaluator.finish();
    assert_eq!(output.coverage.completeness, BehaviorCompleteness::Complete);
    assert!(output.coverage.reason_codes.is_empty());
    assert_eq!(output.groups_tracked, 1);
    assert_eq!(output.records.len(), 1);
    assert!(matches!(
        output.records[0].group,
        BehaviorGroupKey::Device(_)
    ));
    assert!(output.records[0].rules[&BehaviorRuleId::SustainedDownload].hit);
}
