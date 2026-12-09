use std::sync::mpsc;
use std::time::{Duration, Instant};

use netqmon_storage::query::QUERY_LOCK_WAIT;

use super::*;

const DOMAINS: &str = "/internal/domains";
const DESTINATIONS: &str = "/internal/destinations";

#[tokio::test]
async fn concurrent_traffic_queries_do_not_immediately_503() {
    let (_dir, state) = fixture(&[], false);
    let queries = state.traffic_queries.as_ref().unwrap().clone();
    let (first_active, first_started) = mpsc::channel();
    let (release_first, first_release) = mpsc::channel();
    let first = std::thread::spawn(move || {
        serve(&queries, |queries| {
            first_active.send(()).unwrap();
            first_release.recv().unwrap();
            queries.domains(Page {
                limit: 50,
                offset: 0,
            })
        })
        .status()
    });
    first_started.recv().unwrap();

    let (second_active, second_started) = mpsc::channel();
    let (second_done, second_result) = mpsc::channel();
    let second = tokio::task::spawn_blocking(move || {
        second_active.send(()).unwrap();
        let result = tokio::runtime::Handle::current().block_on(get(&state, DOMAINS));
        second_done.send(result).unwrap();
    });
    second_started.recv().unwrap();
    let while_busy = second_result.recv_timeout(Duration::from_millis(30));
    release_first.send(()).unwrap();
    assert_eq!(first.join().unwrap(), StatusCode::OK);
    second.await.unwrap();
    assert_eq!(while_busy, Err(mpsc::RecvTimeoutError::Timeout));
    let (status, body) = second_result.recv().unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn query_busy_still_returns_503_with_retry_after_when_truly_exhausted() {
    let (_dir, state) = fixture(&[], false);
    {
        let mut inner = state.lock();
        let now = now_ms();
        inner
            .storage
            .create_admin("user-1", "admin", "hash", now)
            .unwrap();
        inner
            .storage
            .create_session("user-1", &crate::hash_token("test-session"), now, now + DAY)
            .unwrap();
    }
    let _active = state.traffic_queries.as_ref().unwrap().lock().unwrap();
    for uri in [
        DOMAINS,
        "/internal/policies/options?gateway_id=fixture-gateway&kind=applications",
    ] {
        let start = Instant::now();
        let response = crate::internal_router(state.clone())
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header(axum::http::header::AUTHORIZATION, "Bearer test-session")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(start.elapsed() >= QUERY_LOCK_WAIT, "{uri}");
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{uri}");
        assert_eq!(response.headers()[axum::http::header::RETRY_AFTER], "1");
        let body = to_bytes(response.into_body(), 256 * 1024).await.unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["error"]["code"], "query_busy", "{uri}");
    }
}

#[tokio::test]
async fn first_page_succeeds_with_10k_plus_groups() {
    const GROUPS: u16 = 10_001;
    let mut flows = Vec::new();
    let mut attrs = Vec::new();
    for index in 0..GROUPS {
        let [high, low] = index.to_be_bytes();
        flows.push(FlowDelta {
            remote_ip: vec![198, 51, high, low],
            ..flow(0, DAY, u64::from(index) + 1)
        });
        attrs.push(FlowAttribution {
            domain: Some(format!("host-{index:05}.example")),
            ..Default::default()
        });
    }
    let (_dir, traffic) = fixture_with_hot_session_budget(
        &[(batch(1, DAY, flows), attrs)],
        false,
        Some(crate::tests::LARGE_TEST_HOT_SESSION_BUDGET),
    );
    for (endpoint, key, first) in [
        (DOMAINS, "domain", "host-10000.example"),
        (DESTINATIONS, "remote_ip", "198.51.39.16"),
    ] {
        let page = ok(&traffic, &format!("{endpoint}?limit=50&offset=0")).await;
        assert_eq!(page["pagination"]["total"], GROUPS);
        assert_eq!(page["data"].as_array().unwrap().len(), 50);
        assert_eq!(page["data"][0][key], first);
    }
}

#[tokio::test]
async fn paging_beyond_first_page_is_stable() {
    let old_batch = batch(1, DAY, vec![flow(20, DAY, 30), flow(3, DAY, 30)]);
    let recent = 3 * DAY;
    let recent_batch = batch(
        2,
        recent,
        vec![
            flow(11, recent, 30),
            flow(2, recent, 25),
            FlowDelta {
                client_ip: "2001:db8::2"
                    .parse::<std::net::Ipv6Addr>()
                    .unwrap()
                    .octets()
                    .to_vec(),
                remote_ip: "c633:6403::1"
                    .parse::<std::net::Ipv6Addr>()
                    .unwrap()
                    .octets()
                    .to_vec(),
                ip_version: 6,
                ..flow(1, recent, 30)
            },
        ],
    );
    let domains = |names: &[Option<&str>]| {
        names
            .iter()
            .map(|domain| FlowAttribution {
                domain: domain.map(str::to_owned),
                ..Default::default()
            })
            .collect()
    };
    let (_dir, traffic) = fixture(
        &[
            (old_batch, domains(&[Some("alpha.example"), None])),
            (
                recent_batch,
                domains(&[Some("beta.example"), Some("unknown"), Some("zeta.example")]),
            ),
        ],
        true,
    );

    for (endpoint, key, expected) in [
        (
            DOMAINS,
            "domain",
            &["unknown", "alpha.example", "beta.example", "zeta.example"][..],
        ),
        (
            DESTINATIONS,
            "remote_ip",
            &[
                "198.51.100.3",
                "c633:6403::1",
                "198.51.100.11",
                "198.51.100.20",
                "198.51.100.2",
            ][..],
        ),
    ] {
        let mut groups = Vec::new();
        for offset in (0..expected.len()).step_by(2) {
            let page = ok(&traffic, &format!("{endpoint}?limit=2&offset={offset}")).await;
            assert_eq!(page["pagination"]["total"], expected.len());
            let items = page["data"].as_array().unwrap();
            assert_eq!(items.len(), 2.min(expected.len() - offset));
            groups.extend(items.iter().map(|item| item[key].clone()));
            if endpoint == DOMAINS && offset == 0 {
                assert_eq!(page["data"][0]["upload_bytes"], 55);
            }
        }
        assert_eq!(groups, expected);

        let empty = ok(&traffic, &format!("{endpoint}?limit=2&offset=1000000")).await;
        assert_eq!(empty["pagination"]["total"], expected.len());
        assert_eq!(empty["data"], json!([]));
    }
}
