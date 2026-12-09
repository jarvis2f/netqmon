use super::snapshot::{MAX_REPORTED_ITEMS, RecognitionAggregate, top_n};
use netqmon_storage::query::TimeWindow;
use serde::Serialize;

#[derive(Clone, Debug, Serialize)]
pub(crate) struct Payload {
    schema_version: u8,
    report_id: String,
    generated_at: u64,
    window_start: u64,
    window_end: u64,
    netqmon_version: String,
    rule_version: Option<String>,
    edition: String,
    coverage: Coverage,
    totals: Totals,
    domains: Vec<Domain>,
    ndpi_applications: Vec<Application>,
}
#[derive(Clone, Debug, Serialize)]
struct Coverage {
    from: u64,
    truncated: bool,
}
#[derive(Clone, Debug, Serialize)]
struct Totals {
    flows: u64,
    unmatched_flows: u64,
}
#[derive(Clone, Debug, Serialize)]
struct Domain {
    domain: String,
    flows: u64,
}
#[derive(Clone, Debug, Serialize)]
struct Application {
    application: String,
    flows: u64,
}

pub(crate) fn build_payload(
    report_id: String,
    window: TimeWindow,
    aggregate: &RecognitionAggregate,
    now_ms: u64,
    edition: String,
    rule_version: Option<String>,
) -> Payload {
    Payload {
        schema_version: 1,
        report_id,
        generated_at: now_ms,
        window_start: window.from_ms.max(0) as u64,
        window_end: window.to_ms.max(0) as u64,
        netqmon_version: env!("CARGO_PKG_VERSION").to_owned(),
        rule_version,
        edition,
        coverage: Coverage {
            from: aggregate.coverage_from,
            truncated: aggregate.truncated,
        },
        totals: Totals {
            flows: aggregate.total_flows,
            unmatched_flows: aggregate.unmatched_flows,
        },
        domains: top_n(&aggregate.domains, MAX_REPORTED_ITEMS)
            .into_iter()
            .map(|(domain, flows)| Domain { domain, flows })
            .collect(),
        ndpi_applications: top_n(&aggregate.ndpi, MAX_REPORTED_ITEMS)
            .into_iter()
            .map(|(application, flows)| Application { application, flows })
            .collect(),
    }
}

pub(crate) enum SendOutcome {
    Accepted,
    Duplicate,
    Rejected(String),
    RateLimited,
    Retryable(String),
}

pub(crate) async fn send(http: &reqwest::Client, base_url: &str, payload: &Payload) -> SendOutcome {
    let url = format!(
        "{}/api/v1/recognition/reports",
        base_url.trim_end_matches('/')
    );
    match http
        .post(url)
        .header(
            reqwest::header::USER_AGENT,
            format!("netqmon/{}", env!("CARGO_PKG_VERSION")),
        )
        .timeout(std::time::Duration::from_secs(30))
        .json(payload)
        .send()
        .await
    {
        Ok(response) => {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            if status.is_success() {
                if body.contains("\"duplicate\":true") {
                    SendOutcome::Duplicate
                } else {
                    SendOutcome::Accepted
                }
            } else if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
                SendOutcome::RateLimited
            } else if status == reqwest::StatusCode::BAD_REQUEST
                || status == reqwest::StatusCode::PAYLOAD_TOO_LARGE
            {
                SendOutcome::Rejected(body)
            } else {
                SendOutcome::Retryable(format!("HTTP {status}: {body}"))
            }
        }
        Err(error) => SendOutcome::Retryable(error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloud_reporting::snapshot::RecognitionAggregate;
    use std::collections::BTreeMap;

    fn aggregate() -> RecognitionAggregate {
        let mut domains = BTreeMap::new();
        for index in 0..25_u64 {
            domains.insert(format!("d{index:02}.example.com"), index + 1);
        }
        let mut ndpi = BTreeMap::new();
        for index in 0..25_u64 {
            ndpi.insert(format!("app-{index:02}"), index + 1);
        }
        RecognitionAggregate {
            total_flows: 100,
            unmatched_flows: 60,
            domains,
            ndpi,
            coverage_from: 0,
            truncated: false,
            deadline_hit: false,
        }
    }

    fn window() -> TimeWindow {
        TimeWindow {
            from_ms: 1_000,
            to_ms: 2_000,
        }
    }

    #[test]
    fn payload_keeps_only_contract_fields_and_caps_items() {
        let payload = build_payload(
            "5f0c6a9e-3b7a-4c1e-9f2d-8a1b2c3d4e5f".into(),
            window(),
            &aggregate(),
            1_500,
            "community".into(),
            Some("2026.12".into()),
        );
        let value = serde_json::to_value(&payload).unwrap();
        let object = value.as_object().unwrap();
        let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec![
                "coverage",
                "domains",
                "edition",
                "generated_at",
                "ndpi_applications",
                "netqmon_version",
                "report_id",
                "rule_version",
                "schema_version",
                "totals",
                "window_end",
                "window_start",
            ]
        );
        for forbidden in ["hostname", "ip", "mac", "url", "payload", "client_id"] {
            assert!(!object.contains_key(forbidden));
        }
        let domains = value["domains"].as_array().unwrap();
        assert_eq!(domains.len(), 20);
        assert_eq!(domains[0]["domain"], "d24.example.com");
        assert_eq!(domains[19]["domain"], "d05.example.com");
        assert_eq!(value["ndpi_applications"].as_array().unwrap().len(), 20);
        assert_eq!(value["coverage"]["from"], 0);
        assert_eq!(value["totals"]["flows"], 100);
        assert_eq!(value["totals"]["unmatched_flows"], 60);
    }

    #[test]
    fn payload_clamps_negative_window_bounds() {
        let payload = build_payload(
            "id".into(),
            TimeWindow {
                from_ms: -5,
                to_ms: 10,
            },
            &RecognitionAggregate::default(),
            0,
            "community".into(),
            None,
        );
        assert_eq!(payload.window_start, 0);
        assert_eq!(payload.window_end, 10);
    }
}
