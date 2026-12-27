use chrono::{DateTime, Datelike, Timelike, Utc};
use chrono_tz::Tz;
use netqmon_protocol::policy::{
    FlowVerdict, PolicyActionKind, PolicySnapshotEntry, PolicyWireFrame,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PolicyPreviewRequest {
    pub gateway_id: String,
    pub client_mac: String,
    pub application_id: String,
    pub category_id: String,
    pub application_confidence: f64,
    pub scope: String,
    pub at_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub(crate) struct PolicyPreviewResult {
    pub matched_policies: Vec<PolicyPreviewMatch>,
    pub selected_block_verdict: String,
    pub active_limits: Vec<PolicyPreviewLimit>,
    pub explanation: String,
    pub explanation_code: String,
    pub unsupported_reasons: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub(crate) struct ClientPolicyPreview {
    pub client_matched_policies: Vec<PolicyPreviewMatch>,
    pub selected_client_verdict: String,
    pub active_client_limits: Vec<PolicyPreviewLimit>,
    pub client_unsupported_reasons: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub(crate) struct PolicyPreviewMatch {
    pub policy_id: String,
    pub name: String,
    pub action: String,
    pub priority: u16,
    pub selected: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub(crate) struct PolicyPreviewLimit {
    pub policy_id: String,
    pub name: String,
    pub download_bps: Option<u64>,
    pub upload_bps: Option<u64>,
    pub status: String,
    pub reason_code: Option<String>,
}

pub(crate) fn flow_command_decision(
    evaluation: &PolicyPreviewResult,
) -> (Option<FlowVerdict>, Vec<String>) {
    let selected_policy = || {
        evaluation
            .matched_policies
            .iter()
            .find(|policy| policy.selected)
            .map(|policy| policy.policy_id.clone())
    };
    let supported_limits = || {
        evaluation
            .active_limits
            .iter()
            .filter(|limit| limit.status == "supported")
            .map(|limit| limit.policy_id.clone())
            .collect::<Vec<_>>()
    };

    match evaluation.selected_block_verdict.as_str() {
        "block" => (
            Some(FlowVerdict::Block),
            selected_policy().into_iter().collect(),
        ),
        "allow" => {
            let limits = supported_limits();
            if limits.is_empty() {
                (
                    Some(FlowVerdict::Allow),
                    selected_policy().into_iter().collect(),
                )
            } else {
                (Some(FlowVerdict::Shape), limits)
            }
        }
        _ => {
            let limits = supported_limits();
            if limits.is_empty() {
                (None, Vec::new())
            } else {
                (Some(FlowVerdict::Shape), limits)
            }
        }
    }
}

pub(crate) fn evaluate_preview(
    request: &PolicyPreviewRequest,
    policies: &[PolicySnapshotEntry],
    application_block_supported: bool,
    application_limit_supported: bool,
) -> PolicyPreviewResult {
    let client_mac = request.client_mac.to_ascii_uppercase();
    let mut unsupported_reasons = Vec::new();
    let mut matches = policies
        .iter()
        .filter(|policy| policy.spec.gateway_id == request.gateway_id)
        .filter(|policy| policy.spec.enabled)
        .filter(|policy| policy.spec.network.scope == "internet")
        .filter(|policy| policy.spec.network.direction == "both")
        .filter(|policy| is_application_policy(policy))
        .filter(|policy| schedule_active(policy, request.at_ms))
        .filter(|policy| selectors_match(policy, &client_mac, request))
        .collect::<Vec<_>>();

    if request.scope != "internet" {
        unsupported_reasons.push("unsupported_scope".to_owned());
        matches.clear();
    }
    if request.application_id == "unknown" || request.application_id.starts_with("protocol:") {
        unsupported_reasons.push("application_id_unknown_fail_open".to_owned());
        matches.clear();
    } else if !request.application_confidence.is_finite()
        || !(0.0..=1.0).contains(&request.application_confidence)
    {
        unsupported_reasons.push("invalid_application_confidence".to_owned());
        matches.clear();
    }

    matches.sort_by(|left, right| {
        left.spec
            .priority
            .cmp(&right.spec.priority)
            .then_with(|| specificity(right, request).cmp(&specificity(left, request)))
            .then_with(|| left.id.cmp(&right.id))
    });

    let winning_verdict = matches.iter().find(|policy| {
        matches!(
            policy.spec.action.kind,
            PolicyActionKind::Block | PolicyActionKind::Allow
        )
    });
    let verdict = winning_verdict.map_or_else(
        || "none".to_owned(),
        |policy| {
            if policy.spec.selectors.clients.is_empty() {
                unsupported_reasons.push("application_client_selector_required".to_owned());
                return "unsupported".to_owned();
            }
            match policy.spec.action.kind {
                PolicyActionKind::Block if application_block_supported => "block".to_owned(),
                PolicyActionKind::Allow if application_block_supported => "allow".to_owned(),
                _ => {
                    unsupported_reasons.push("unsupported_application_block".to_owned());
                    "unsupported".to_owned()
                }
            }
        },
    );

    let mut active_limits = Vec::new();
    for policy in matches
        .iter()
        .filter(|policy| policy.spec.action.kind == PolicyActionKind::Limit)
    {
        let (status, reason_code) = if policy.spec.selectors.clients.is_empty() {
            unsupported_reasons.push("application_client_selector_required".to_owned());
            (
                "unsupported",
                Some("application_client_selector_required".to_owned()),
            )
        } else if !application_limit_supported {
            unsupported_reasons.push("unsupported_application_shaping".to_owned());
            (
                "unsupported",
                Some("unsupported_application_shaping".to_owned()),
            )
        } else {
            ("supported", None)
        };
        active_limits.push(PolicyPreviewLimit {
            policy_id: policy.id.clone(),
            name: policy.spec.name.clone(),
            download_bps: policy.spec.action.download_bps,
            upload_bps: policy.spec.action.upload_bps,
            status: status.to_owned(),
            reason_code,
        });
    }

    unsupported_reasons.sort();
    unsupported_reasons.dedup();
    let selected_id = winning_verdict.map(|policy| policy.id.as_str());
    let matched_policies = matches
        .iter()
        .map(|policy| PolicyPreviewMatch {
            policy_id: policy.id.clone(),
            name: policy.spec.name.clone(),
            action: action_name(policy.spec.action.kind).to_owned(),
            priority: policy.spec.priority,
            selected: selected_id == Some(policy.id.as_str()),
        })
        .collect::<Vec<_>>();
    let (explanation_code, explanation) = if request.scope != "internet" {
        (
            "unsupported_scope",
            "Application policies only apply to internet flows.",
        )
    } else if request.application_id == "unknown" || request.application_id.starts_with("protocol:")
    {
        (
            "application_id_unknown_fail_open",
            "The application is unknown, so application policies fail open.",
        )
    } else if matches.is_empty() {
        (
            "no_match",
            "No enabled application policy matches this client, application, confidence, and time window.",
        )
    } else if verdict == "unsupported" {
        (
            "unsupported_capability",
            "A policy matches, but this gateway has no verified application-flow enforcement capability.",
        )
    } else if verdict == "block" {
        (
            "block_selected",
            "The selected application policy blocks this identified flow after classification.",
        )
    } else if verdict == "allow" {
        (
            "allow_selected",
            "The selected application allow rule clears an application-layer block; client blocks and limits still apply.",
        )
    } else {
        (
            "limit_only_match",
            "An application policy matches; its action does not select a block or allow verdict.",
        )
    };

    PolicyPreviewResult {
        matched_policies,
        selected_block_verdict: verdict,
        active_limits,
        explanation: explanation.to_owned(),
        explanation_code: explanation_code.to_owned(),
        unsupported_reasons,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_client_policies(
    gateway_id: &str,
    client_mac: &str,
    scope: &str,
    at_ms: i64,
    policies: &[PolicySnapshotEntry],
    client_block_supported: bool,
    client_limit_supported: bool,
    client_total_limit_supported: bool,
) -> ClientPolicyPreview {
    let client_mac = client_mac.to_ascii_uppercase();
    let mut unsupported_reasons = Vec::new();
    let mut matches = policies
        .iter()
        .filter(|policy| policy.spec.gateway_id == gateway_id)
        .filter(|policy| policy.spec.enabled)
        .filter(|policy| !is_application_policy(policy))
        .filter(|policy| policy.spec.network.direction == "both")
        .filter(|policy| {
            policy.spec.network.scope == scope
                || netqmon_protocol::policy::is_client_total_spec(&policy.spec)
        })
        .filter(|policy| schedule_active(policy, at_ms))
        .filter(|policy| {
            !policy.spec.selectors.clients.is_empty()
                && policy
                    .spec
                    .selectors
                    .clients
                    .iter()
                    .any(|client| client.eq_ignore_ascii_case(&client_mac))
        })
        .collect::<Vec<_>>();

    matches.sort_by(|left, right| {
        left.spec
            .priority
            .cmp(&right.spec.priority)
            .then_with(|| left.id.cmp(&right.id))
    });

    let winning_verdict = matches.iter().find(|policy| {
        matches!(
            policy.spec.action.kind,
            PolicyActionKind::Block | PolicyActionKind::Allow
        )
    });
    let verdict = winning_verdict.map_or_else(
        || "none".to_owned(),
        |policy| match policy.spec.action.kind {
            PolicyActionKind::Block if client_block_supported => "block".to_owned(),
            PolicyActionKind::Allow if client_block_supported => "allow".to_owned(),
            _ => {
                unsupported_reasons.push("client_block_unsupported".to_owned());
                "unsupported".to_owned()
            }
        },
    );

    let mut active_limits = Vec::new();
    for policy in matches
        .iter()
        .filter(|policy| policy.spec.action.kind == PolicyActionKind::Limit)
    {
        let is_total = netqmon_protocol::policy::is_client_total_spec(&policy.spec);
        let (status, reason_code) = if is_total {
            if client_total_limit_supported {
                ("supported", None)
            } else {
                unsupported_reasons.push("priority_backend_required".to_owned());
                ("unsupported", Some("priority_backend_required".to_owned()))
            }
        } else if client_limit_supported {
            ("supported", None)
        } else {
            unsupported_reasons.push("unsupported_topology".to_owned());
            ("unsupported", Some("unsupported_topology".to_owned()))
        };
        active_limits.push(PolicyPreviewLimit {
            policy_id: policy.id.clone(),
            name: policy.spec.name.clone(),
            download_bps: policy.spec.action.download_bps,
            upload_bps: policy.spec.action.upload_bps,
            status: status.to_owned(),
            reason_code,
        });
    }

    unsupported_reasons.sort();
    unsupported_reasons.dedup();
    let selected_id = winning_verdict.map(|policy| policy.id.as_str());
    let client_matched_policies = matches
        .iter()
        .map(|policy| PolicyPreviewMatch {
            policy_id: policy.id.clone(),
            name: policy.spec.name.clone(),
            action: action_name(policy.spec.action.kind).to_owned(),
            priority: policy.spec.priority,
            selected: selected_id == Some(policy.id.as_str()),
        })
        .collect();

    ClientPolicyPreview {
        client_matched_policies,
        selected_client_verdict: verdict,
        active_client_limits: active_limits,
        client_unsupported_reasons: unsupported_reasons,
    }
}

pub(crate) fn flow_verdict_expiry(
    frame: &PolicyWireFrame,
    policy_ids: &[String],
    now_ms: i64,
    ttl_ms: i64,
) -> Option<i64> {
    let PolicyWireFrame::PolicySnapshot {
        policies,
        schedule_intervals,
        valid_until_ms,
        ..
    } = frame
    else {
        return None;
    };
    if policy_ids.is_empty() || now_ms < 0 || now_ms >= *valid_until_ms || ttl_ms <= 0 {
        return None;
    }
    let mut expiry = now_ms.saturating_add(ttl_ms).min(*valid_until_ms);
    for policy_id in policy_ids {
        let policy = policies.iter().find(|policy| policy.id == *policy_id)?;
        if !policy.spec.enabled {
            return None;
        }
        if policy.spec.schedule.is_some() {
            let intervals = schedule_intervals
                .iter()
                .find(|intervals| intervals.policy_id == *policy_id)?;
            let active_end = intervals
                .intervals
                .iter()
                .find(|interval| interval.start_ms <= now_ms && now_ms < interval.end_ms)?
                .end_ms;
            expiry = expiry.min(active_end);
        }
    }
    (expiry > now_ms).then_some(expiry)
}

fn is_application_policy(policy: &PolicySnapshotEntry) -> bool {
    !policy.spec.selectors.applications.is_empty() || !policy.spec.selectors.categories.is_empty()
}

fn selectors_match(
    policy: &PolicySnapshotEntry,
    client_mac: &str,
    request: &PolicyPreviewRequest,
) -> bool {
    let selectors = &policy.spec.selectors;
    let client_matches = selectors.clients.is_empty()
        || selectors
            .clients
            .iter()
            .any(|client| client.eq_ignore_ascii_case(client_mac));
    let application_matches = selectors.applications.is_empty()
        || selectors
            .applications
            .iter()
            .any(|application| application == &request.application_id);
    let category_matches = selectors.categories.is_empty()
        || selectors
            .categories
            .iter()
            .any(|category| category == &request.category_id);
    let app_condition = if selectors.applications.is_empty() {
        category_matches
    } else if selectors.categories.is_empty() {
        application_matches
    } else {
        application_matches || category_matches
    };
    client_matches
        && app_condition
        && request.application_confidence >= selectors.min_application_confidence
}

fn specificity(policy: &PolicySnapshotEntry, request: &PolicyPreviewRequest) -> u8 {
    let selectors = &policy.spec.selectors;
    let client_matched = !selectors.clients.is_empty()
        && selectors
            .clients
            .iter()
            .any(|client| client.eq_ignore_ascii_case(&request.client_mac));
    let application_matched = !selectors.applications.is_empty()
        && selectors
            .applications
            .iter()
            .any(|application| application == &request.application_id);
    let category_matched = !selectors.categories.is_empty()
        && selectors
            .categories
            .iter()
            .any(|category| category == &request.category_id);
    let target_specificity = if application_matched {
        2
    } else {
        u8::from(category_matched)
    };
    u8::from(client_matched).saturating_add(target_specificity)
}

fn schedule_active(policy: &PolicySnapshotEntry, at_ms: i64) -> bool {
    let Some(schedule) = &policy.spec.schedule else {
        return true;
    };
    let Some(at) = DateTime::<Utc>::from_timestamp_millis(at_ms) else {
        return false;
    };
    let Ok(timezone) = schedule.timezone.parse::<Tz>() else {
        return false;
    };
    let local = at.with_timezone(&timezone);
    let weekday = match local.weekday().num_days_from_monday() {
        0 => netqmon_protocol::policy::PolicyWeekday::Mon,
        1 => netqmon_protocol::policy::PolicyWeekday::Tue,
        2 => netqmon_protocol::policy::PolicyWeekday::Wed,
        3 => netqmon_protocol::policy::PolicyWeekday::Thu,
        4 => netqmon_protocol::policy::PolicyWeekday::Fri,
        5 => netqmon_protocol::policy::PolicyWeekday::Sat,
        _ => netqmon_protocol::policy::PolicyWeekday::Sun,
    };
    let previous = previous_weekday(weekday);
    let minute = local.hour() * 60 + local.minute();
    schedule.windows.iter().any(|window| {
        let Some(start) = super::validation::parse_schedule_minute(&window.start, false) else {
            return false;
        };
        let Some(end) = super::validation::parse_schedule_minute(&window.end, true) else {
            return false;
        };
        if start < end {
            window.days.contains(&weekday) && minute >= start && minute < end
        } else if start > end {
            (window.days.contains(&weekday) && minute >= start)
                || (end > 0 && window.days.contains(&previous) && minute < end)
        } else {
            false
        }
    })
}

const fn previous_weekday(
    day: netqmon_protocol::policy::PolicyWeekday,
) -> netqmon_protocol::policy::PolicyWeekday {
    use netqmon_protocol::policy::PolicyWeekday;
    match day {
        PolicyWeekday::Mon => PolicyWeekday::Sun,
        PolicyWeekday::Tue => PolicyWeekday::Mon,
        PolicyWeekday::Wed => PolicyWeekday::Tue,
        PolicyWeekday::Thu => PolicyWeekday::Wed,
        PolicyWeekday::Fri => PolicyWeekday::Thu,
        PolicyWeekday::Sat => PolicyWeekday::Fri,
        PolicyWeekday::Sun => PolicyWeekday::Sat,
    }
}

fn action_name(action: PolicyActionKind) -> &'static str {
    match action {
        PolicyActionKind::Block => "block",
        PolicyActionKind::Allow => "allow",
        PolicyActionKind::Limit => "limit",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netqmon_protocol::policy::{
        PolicyAction, PolicyNetworkSelector, PolicySchedule, PolicyScheduleWindow, PolicySelectors,
        PolicySpecV1, PolicyWeekday,
    };

    fn policy(
        id: &str,
        priority: u16,
        action: PolicyActionKind,
        clients: Vec<&str>,
        applications: Vec<&str>,
        categories: Vec<&str>,
    ) -> PolicySnapshotEntry {
        PolicySnapshotEntry {
            id: id.to_owned(),
            spec: PolicySpecV1 {
                schema_version: 1,
                gateway_id: "gw".to_owned(),
                name: id.to_owned(),
                description: String::new(),
                enabled: true,
                priority,
                selectors: PolicySelectors {
                    clients: clients.into_iter().map(str::to_owned).collect(),
                    applications: applications.into_iter().map(str::to_owned).collect(),
                    categories: categories.into_iter().map(str::to_owned).collect(),
                    min_application_confidence: 0.85,
                },
                network: PolicyNetworkSelector {
                    scope: "internet".to_owned(),
                    direction: "both".to_owned(),
                },
                action: PolicyAction {
                    kind: action,
                    download_bps: (action == PolicyActionKind::Limit).then_some(5_000_000),
                    upload_bps: None,
                },
                schedule: None,
            },
        }
    }

    fn request(application_id: &str, category_id: &str) -> PolicyPreviewRequest {
        PolicyPreviewRequest {
            gateway_id: "gw".to_owned(),
            client_mac: "02:00:00:00:00:01".to_owned(),
            application_id: application_id.to_owned(),
            category_id: category_id.to_owned(),
            application_confidence: 0.95,
            scope: "internet".to_owned(),
            at_ms: 1_800_000_000_000,
        }
    }

    #[test]
    fn unknown_and_low_confidence_flows_fail_open() {
        let policies = [policy(
            "block",
            1,
            PolicyActionKind::Block,
            vec![],
            vec!["video"],
            vec![],
        )];
        let unknown = evaluate_preview(&request("unknown", "unknown"), &policies, true, true);
        assert_eq!(unknown.selected_block_verdict, "none");
        assert!(
            unknown
                .unsupported_reasons
                .contains(&"application_id_unknown_fail_open".to_owned())
        );

        let mut low = request("video", "streaming");
        low.application_confidence = 0.5;
        let result = evaluate_preview(&low, &policies, true, true);
        assert!(result.matched_policies.is_empty());
    }

    #[test]
    fn specific_client_application_rule_wins_with_stable_tie_breaks() {
        let policies = [
            policy(
                "global",
                5,
                PolicyActionKind::Block,
                vec![],
                vec!["video"],
                vec![],
            ),
            policy(
                "client",
                5,
                PolicyActionKind::Allow,
                vec!["02:00:00:00:00:01"],
                vec!["video"],
                vec![],
            ),
        ];
        let result = evaluate_preview(&request("video", "streaming"), &policies, true, true);
        assert_eq!(result.selected_block_verdict, "allow");
        assert!(
            result
                .matched_policies
                .iter()
                .any(|item| item.policy_id == "client" && item.selected)
        );
    }

    #[test]
    fn application_allow_clears_block_and_keeps_matching_limit_active() {
        let policies = [
            policy(
                "application-block",
                10,
                PolicyActionKind::Block,
                vec!["02:00:00:00:00:01"],
                vec!["video"],
                vec![],
            ),
            policy(
                "application-allow",
                5,
                PolicyActionKind::Allow,
                vec!["02:00:00:00:00:01"],
                vec!["video"],
                vec![],
            ),
            policy(
                "application-limit",
                20,
                PolicyActionKind::Limit,
                vec!["02:00:00:00:00:01"],
                vec!["video"],
                vec![],
            ),
        ];

        let result = evaluate_preview(&request("video", "streaming"), &policies, true, true);

        assert_eq!(result.selected_block_verdict, "allow");
        assert!(
            result
                .matched_policies
                .iter()
                .any(|item| item.policy_id == "application-allow" && item.selected)
        );
        assert_eq!(result.active_limits.len(), 1);
        assert_eq!(result.active_limits[0].policy_id, "application-limit");
        assert_eq!(result.active_limits[0].status, "supported");
        assert!(result.unsupported_reasons.is_empty());
        assert_eq!(
            flow_command_decision(&result),
            (
                Some(FlowVerdict::Shape),
                vec!["application-limit".to_owned()]
            )
        );
    }

    #[test]
    fn allow_does_not_hide_an_unsupported_application_limit() {
        let policies = [
            policy(
                "application-block",
                10,
                PolicyActionKind::Block,
                vec!["02:00:00:00:00:01"],
                vec!["video"],
                vec![],
            ),
            policy(
                "application-allow",
                5,
                PolicyActionKind::Allow,
                vec!["02:00:00:00:00:01"],
                vec!["video"],
                vec![],
            ),
            policy(
                "application-limit",
                20,
                PolicyActionKind::Limit,
                vec!["02:00:00:00:00:01"],
                vec!["video"],
                vec![],
            ),
        ];

        let result = evaluate_preview(&request("video", "streaming"), &policies, true, false);

        assert_eq!(result.selected_block_verdict, "allow");
        assert_eq!(result.active_limits.len(), 1);
        assert_eq!(result.active_limits[0].status, "unsupported");
        assert!(
            result
                .unsupported_reasons
                .contains(&"unsupported_application_shaping".to_owned())
        );
        assert_eq!(
            flow_command_decision(&result),
            (
                Some(FlowVerdict::Allow),
                vec!["application-allow".to_owned()]
            )
        );
    }

    #[test]
    fn category_match_requires_a_known_application_and_limits_are_capability_gated() {
        let policies = [
            policy(
                "category",
                5,
                PolicyActionKind::Block,
                vec![],
                vec![],
                vec!["streaming"],
            ),
            policy(
                "limit",
                10,
                PolicyActionKind::Limit,
                vec!["02:00:00:00:00:01"],
                vec!["video"],
                vec![],
            ),
            policy(
                "global-limit",
                20,
                PolicyActionKind::Limit,
                vec![],
                vec!["video"],
                vec![],
            ),
        ];
        let result = evaluate_preview(&request("video", "streaming"), &policies, false, false);
        assert_eq!(result.selected_block_verdict, "unsupported");
        assert_eq!(result.active_limits.len(), 2);
        assert!(
            result
                .unsupported_reasons
                .contains(&"application_client_selector_required".to_owned())
        );
        assert!(
            result
                .unsupported_reasons
                .contains(&"unsupported_application_shaping".to_owned())
        );

        let unknown = evaluate_preview(&request("unknown", "streaming"), &policies, true, true);
        assert_eq!(unknown.matched_policies.len(), 0);
    }

    #[test]
    fn application_limits_are_selected_only_when_the_agent_reports_shaping_support() {
        let policies = [policy(
            "app-limit",
            10,
            PolicyActionKind::Limit,
            vec!["02:00:00:00:00:01"],
            vec!["video"],
            vec![],
        )];
        let supported = evaluate_preview(&request("video", "streaming"), &policies, true, true);
        assert_eq!(supported.active_limits.len(), 1);
        assert_eq!(supported.active_limits[0].status, "supported");
        assert!(supported.unsupported_reasons.is_empty());

        let unsupported = evaluate_preview(&request("video", "streaming"), &policies, true, false);
        assert_eq!(unsupported.active_limits[0].status, "unsupported");
        assert_eq!(
            unsupported.active_limits[0].reason_code.as_deref(),
            Some("unsupported_application_shaping")
        );
    }

    #[test]
    fn schedule_evaluation_uses_the_supplied_instant_and_timezone() {
        let mut entry = policy(
            "scheduled",
            1,
            PolicyActionKind::Block,
            vec![],
            vec!["video"],
            vec![],
        );
        entry.spec.schedule = Some(PolicySchedule {
            timezone: "America/New_York".to_owned(),
            windows: vec![PolicyScheduleWindow {
                days: vec![PolicyWeekday::Sun],
                start: "01:00".to_owned(),
                end: "02:00".to_owned(),
            }],
        });
        let inside = request("video", "streaming");
        let start = DateTime::parse_from_rfc3339("2027-01-03T06:30:00Z")
            .unwrap()
            .timestamp_millis();
        let mut inside = inside;
        inside.at_ms = start;
        assert!(
            evaluate_preview(&inside, &[entry.clone()], true, true)
                .matched_policies
                .len()
                == 1
        );
        inside.at_ms += 60 * 60 * 1000;
        assert!(
            evaluate_preview(&inside, &[entry], true, true)
                .matched_policies
                .is_empty()
        );
    }

    #[test]
    fn flow_verdict_expiry_never_crosses_a_scheduled_window() {
        let mut entry = policy(
            "scheduled",
            1,
            PolicyActionKind::Block,
            vec![],
            vec!["video"],
            vec![],
        );
        entry.spec.schedule = Some(PolicySchedule {
            timezone: "UTC".to_owned(),
            windows: vec![PolicyScheduleWindow {
                days: vec![PolicyWeekday::Mon],
                start: "00:00".to_owned(),
                end: "01:00".to_owned(),
            }],
        });
        let frame = PolicyWireFrame::snapshot(
            "gw".to_owned(),
            "00000000-0000-0000-0000-000000000001".to_owned(),
            1,
            1,
            1_000,
            100_000,
            vec![entry],
            vec![netqmon_protocol::policy::PolicyScheduleIntervals {
                policy_id: "scheduled".to_owned(),
                intervals: vec![netqmon_protocol::policy::PolicyScheduleInterval {
                    start_ms: 2_000,
                    end_ms: 3_000,
                }],
            }],
        )
        .unwrap();
        let ids = vec!["scheduled".to_owned()];
        assert_eq!(
            flow_verdict_expiry(&frame, &ids, 2_500, 10_000),
            Some(3_000)
        );
        assert_eq!(flow_verdict_expiry(&frame, &ids, 3_000, 10_000), None);
    }

    #[test]
    fn specificity_scores_only_matched_dimensions() {
        let policies = [
            policy(
                "broad-netflix-or-streaming",
                10,
                PolicyActionKind::Block,
                vec!["02:00:00:00:00:01"],
                vec!["netflix"],
                vec!["streaming"],
            ),
            policy(
                "exact-youtube",
                10,
                PolicyActionKind::Allow,
                vec!["02:00:00:00:00:01"],
                vec!["youtube"],
                vec![],
            ),
        ];
        let result = evaluate_preview(&request("youtube", "streaming"), &policies, true, true);
        assert_eq!(result.selected_block_verdict, "allow");
        assert!(
            result
                .matched_policies
                .iter()
                .any(|item| item.policy_id == "exact-youtube" && item.selected)
        );
    }

    #[test]
    fn overnight_and_end_of_day_schedules_evaluate_without_midnight_gap() {
        let mut overnight = policy(
            "overnight",
            1,
            PolicyActionKind::Block,
            vec!["02:00:00:00:00:01"],
            vec!["youtube"],
            vec![],
        );
        overnight.spec.schedule = Some(PolicySchedule {
            timezone: "UTC".to_owned(),
            windows: vec![PolicyScheduleWindow {
                days: vec![PolicyWeekday::Mon],
                start: "22:00".to_owned(),
                end: "07:00".to_owned(),
            }],
        });

        // 2026-10-05 is Monday.
        let mut req = request("youtube", "streaming");
        req.at_ms = DateTime::parse_from_rfc3339("2026-10-05T23:59:30Z")
            .unwrap()
            .timestamp_millis();
        assert_eq!(
            evaluate_preview(&req, &[overnight.clone()], true, true).selected_block_verdict,
            "block"
        );
        req.at_ms = DateTime::parse_from_rfc3339("2026-10-06T00:00:00Z")
            .unwrap()
            .timestamp_millis();
        assert_eq!(
            evaluate_preview(&req, &[overnight.clone()], true, true).selected_block_verdict,
            "block"
        );
        req.at_ms = DateTime::parse_from_rfc3339("2026-10-06T06:59:59Z")
            .unwrap()
            .timestamp_millis();
        assert_eq!(
            evaluate_preview(&req, &[overnight.clone()], true, true).selected_block_verdict,
            "block"
        );
        req.at_ms = DateTime::parse_from_rfc3339("2026-10-06T07:00:00Z")
            .unwrap()
            .timestamp_millis();
        assert_eq!(
            evaluate_preview(&req, &[overnight], true, true).selected_block_verdict,
            "none"
        );

        let mut end_of_day = policy(
            "end-of-day",
            1,
            PolicyActionKind::Block,
            vec!["02:00:00:00:00:01"],
            vec!["youtube"],
            vec![],
        );
        end_of_day.spec.schedule = Some(PolicySchedule {
            timezone: "UTC".to_owned(),
            windows: vec![PolicyScheduleWindow {
                days: vec![PolicyWeekday::Mon],
                start: "22:00".to_owned(),
                end: "24:00".to_owned(),
            }],
        });
        req.at_ms = DateTime::parse_from_rfc3339("2026-10-05T23:59:59Z")
            .unwrap()
            .timestamp_millis();
        assert_eq!(
            evaluate_preview(&req, &[end_of_day.clone()], true, true).selected_block_verdict,
            "block"
        );
        req.at_ms = DateTime::parse_from_rfc3339("2026-10-06T00:00:00Z")
            .unwrap()
            .timestamp_millis();
        assert_eq!(
            evaluate_preview(&req, &[end_of_day], true, true).selected_block_verdict,
            "none"
        );
    }

    #[test]
    fn protocol_fallback_application_id_fails_open_in_evaluator() {
        let policies = [policy(
            "block",
            1,
            PolicyActionKind::Block,
            vec!["02:00:00:00:00:01"],
            vec!["protocol:quic"],
            vec!["streaming"],
        )];
        let result = evaluate_preview(
            &request("protocol:quic", "streaming"),
            &policies,
            true,
            true,
        );
        assert_eq!(result.selected_block_verdict, "none");
        assert!(
            result
                .unsupported_reasons
                .contains(&"application_id_unknown_fail_open".to_owned())
        );
    }
}
