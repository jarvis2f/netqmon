use super::*;

#[tokio::test]
async fn heartbeat_with_another_mac_preserves_device_traffic_time() {
    let traffic_at = DAY + 111;
    let heartbeat_at = DAY + 555;
    let traffic = flow(1, traffic_at, 100);
    let mut first = batch(1, traffic_at, vec![traffic.clone()]);
    let other_mac = vec![2, 0, 0, 0, 0, 2];
    first.device_observations.push(DeviceObservation {
        mac: other_mac.clone(),
        ip: vec![10, 0, 0, 3],
        hostname: "fixture-other".into(),
        last_seen_unix_ms: traffic_at,
        ..Default::default()
    });
    let mut heartbeat = batch(
        2,
        heartbeat_at,
        vec![FlowDelta {
            client_mac: other_mac,
            last_seen_unix_ms: heartbeat_at,
            upload_bytes: 0,
            download_bytes: 0,
            packets: 0,
            ..traffic
        }],
    );
    heartbeat.device_observations.clear();
    let (_dir, traffic) = fixture(&[(first, vec![]), (heartbeat, vec![])], true);
    assert_no_legacy_tables(&traffic);

    let activity = |response: Value| {
        response["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| {
                (
                    row["name"].as_str().unwrap().to_owned(),
                    row["last_traffic_seen"].clone(),
                )
            })
            .collect::<HashMap<_, _>>()
    };
    let all = activity(ok(&traffic, "/internal/clients").await);
    let through_traffic = format!("/internal/clients?from={DAY}&to={}", DAY + 200);
    assert_eq!(activity(ok(&traffic, &through_traffic).await), all);
    assert_eq!(all["fixture-laptop"], traffic_at);
    assert_eq!(all["fixture-other"], Value::Null);
    let through_heartbeat = format!(
        "/internal/clients?from={heartbeat_at}&to={}",
        heartbeat_at + 1
    );
    assert!(
        activity(ok(&traffic, &through_heartbeat).await)
            .values()
            .all(Value::is_null)
    );
}

#[tokio::test]
async fn application_client_count_uses_session_last_seen_in_exact_window() {
    let first_at = HOUR + 15;
    let last_at = HOUR + MINUTE + 23;
    let first = FlowDelta {
        lifecycle: FlowLifecycle::Active as i32,
        ..flow(1, first_at, 100)
    };
    let last = FlowDelta {
        first_seen_unix_ms: first_at,
        ..flow(1, last_at, 200)
    };
    let attribution = FlowAttribution {
        application_id: "long-flow-app".into(),
        ..Default::default()
    };
    let fixtures = [
        (batch(1, first_at, vec![first]), vec![attribution.clone()]),
        (batch(2, last_at, vec![last]), vec![attribution]),
    ];
    for archive in [false, true] {
        let (_dir, traffic) = fixture(&fixtures, archive);
        let mut expected_counts = Vec::new();
        for (from, to, count) in [
            (HOUR, HOUR + MINUTE, 0),
            (HOUR, last_at, 0),
            (HOUR + MINUTE, last_at + 1, 1),
        ] {
            let uri = format!("/internal/applications?from={from}&to={to}");
            let expected = frozen_v1_http("pre2_fix", 91, &uri);
            let row = &expected["data"][0];
            assert_eq!(row["application_id"], "long-flow-app");
            assert_eq!(row["client_count"], count);
            expected_counts.push((uri, row["client_count"].clone()));
        }
        assert_no_legacy_tables(&traffic);
        for (uri, count) in expected_counts {
            let actual = ok(&traffic, &uri).await;
            let row = &actual["data"][0];
            assert_eq!(row["application_id"], "long-flow-app");
            assert_eq!(row["client_count"], count, "{uri}, archive={archive}");
        }
    }
}

#[tokio::test]
async fn application_organization_follows_current_session_attribution() {
    let first = flow(1, DAY, 100);
    let other = flow(2, DAY + 1, 50);
    let old_app = FlowAttribution {
        application_id: "before-app".into(),
        organization_id: "before-org".into(),
        ..Default::default()
    };
    let unknown_org = FlowAttribution {
        organization_id: "unknown".into(),
        ..old_app.clone()
    };
    let (_dir, traffic) = fixture(
        &[(
            batch(1, DAY + 1, vec![first.clone(), other]),
            vec![old_app, unknown_org],
        )],
        false,
    );
    assert_no_legacy_tables(&traffic);
    let uri = "/internal/applications";
    let organization = |response: &Value, app: &str| {
        response["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["application_id"] == app)
            .unwrap()["organization_id"]
            .clone()
    };
    assert_eq!(
        organization(&ok(&traffic, uri).await, "before-app"),
        "before-org"
    );

    traffic
        .traffic_queries
        .as_ref()
        .unwrap()
        .lock()
        .unwrap()
        .backend
        .reclassify_flow(
            "fixture-gateway",
            &first,
            &FlowAttribution {
                application_id: "after-app".into(),
                application_confidence: 1.0,
                organization_id: "after-org".into(),
                organization_confidence: 1.0,
                ..Default::default()
            },
            DAY + 2,
        )
        .unwrap();

    let after = ok(&traffic, uri).await;
    assert_eq!(organization(&after, "after-app"), "after-org");
    assert_eq!(organization(&after, "before-app"), Value::Null);
}
