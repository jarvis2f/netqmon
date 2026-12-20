use super::{config::NetworkQualityLocalConfig, runtime::now, transport::Queue};
use netqmon_protocol::v1::{
    QualityCoverage, QualityMetrics, QualityObservation, QualityTarget, quality_observation::Detail,
};
use std::cell::RefCell;
use std::{collections::BTreeMap, net::IpAddr, time::Duration};

type Path = (String, String);
#[derive(Default)]
struct Epoch {
    index: u64,
    votes: BTreeMap<Path, BTreeMap<IpAddr, bool>>,
}
#[derive(Default)]
pub(super) struct Availability(RefCell<Epoch>);
impl Availability {
    pub fn invalidate(&self) {
        for votes in self.0.borrow_mut().votes.values_mut() {
            votes.clear();
        }
    }

    pub fn resolve_path(&self, family: &str, path: &str) {
        if !path.is_empty() {
            let mut epoch = self.0.borrow_mut();
            epoch.votes.remove(&(String::new(), family.to_owned()));
            epoch
                .votes
                .entry((path.to_owned(), family.to_owned()))
                .or_default();
        }
    }

    pub fn record(&self, t: &QualityTarget, at: u64, address: &str, result: &str) {
        let mut epoch = self.0.borrow_mut();
        if at / 10_000 != epoch.index {
            return;
        }
        let Ok(ip) = address.parse() else { return };
        if !NetworkQualityLocalConfig::default().permits(ip, t) {
            return;
        }
        let success = match result {
            "success" => true,
            "timeout" | "unreachable" => false,
            _ => return,
        };
        if let Some(votes) = epoch.votes.get_mut(&(t.path.clone(), t.family.clone())) {
            *votes.entry(ip).or_default() |= success;
        }
    }

    pub async fn run(&self, targets: &[QualityTarget], revision: u64, queue: &Queue) {
        loop {
            let start = now();
            let index = start / 10_000;
            let votes = targets
                .iter()
                .filter(|t| t.enabled)
                .map(|t| ((t.path.clone(), t.family.clone()), BTreeMap::new()))
                .collect();
            self.0.replace(Epoch { index, votes });
            tokio::time::sleep(Duration::from_millis(10_000 - start % 10_000)).await;
            let end = now();
            let epoch = self.0.take();
            if end / 10_000 != index + 1 {
                continue;
            }
            for ((path, family), votes) in epoch.votes {
                let successes = votes.values().filter(|v| **v).count();
                let (reason, known, up) = if successes >= 2 {
                    ("wan_available", 1, 1)
                } else if successes == 0 && votes.len() >= 2 {
                    ("wan_unavailable", 1, 0)
                } else {
                    ("wan_unknown", 0, 0)
                };
                queue.push(&QualityObservation {
                    observed_at_ms: (index + 1) * 10_000 - 1,
                    path,
                    family,
                    config_revision: revision,
                    metrics: Some(QualityMetrics {
                        eligible: 1,
                        observed: known,
                        excluded: 1 - known,
                        attempts: known,
                        successes: up,
                        ..Default::default()
                    }),
                    detail: Some(Detail::Coverage(QualityCoverage {
                        reasons: vec![reason.into()],
                    })),
                    ..Default::default()
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Availability, Epoch};
    use crate::quality::{runtime::now, transport::Queue};
    use netqmon_protocol::v1::{QualityTarget, quality_observation::Detail};
    use std::{collections::BTreeMap, net::IpAddr, time::Duration};

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    fn probe_target(id: &str, path: &str, family: &str, enabled: bool) -> QualityTarget {
        QualityTarget {
            id: id.to_owned(),
            label: "probe".to_owned(),
            host: "1.1.1.1".to_owned(),
            family: family.to_owned(),
            method: "tcp".to_owned(),
            port: 443,
            path: path.to_owned(),
            interval_seconds: 10,
            timeout_ms: 200,
            enabled,
            confirmed: true,
        }
    }

    #[test]
    fn record_filters_epoch_address_result_and_security_and_ors_success() {
        let availability = Availability::default();
        let target = probe_target("wan4", "wan", "ipv4", true);
        let mut epoch = Epoch::default();
        epoch.index = 1;
        epoch
            .votes
            .insert(("wan".to_owned(), "ipv4".to_owned()), BTreeMap::new());
        availability.0.replace(epoch);

        availability.record(&target, 5_000, "1.1.1.1", "success");
        availability.record(&target, 15_000, "not-an-ip", "success");
        availability.record(&target, 15_000, "1.1.1.1", "refused");
        availability.record(&target, 15_000, "10.0.0.1", "success");
        availability.record(
            &probe_target("wan6", "wan", "ipv6", true),
            15_000,
            "2606:4700::1111",
            "success",
        );
        availability.record(&target, 15_000, "1.1.1.1", "timeout");
        availability.record(&target, 15_000, "8.8.8.8", "unreachable");
        let epoch = availability.0.borrow();
        let votes = epoch
            .votes
            .get(&("wan".to_owned(), "ipv4".to_owned()))
            .unwrap();
        assert_eq!(votes.len(), 2);
        assert_eq!(votes.get(&ip("1.1.1.1")), Some(&false));
        assert_eq!(votes.get(&ip("8.8.8.8")), Some(&false));
        drop(epoch);

        availability.record(&target, 15_000, "1.1.1.1", "success");
        let epoch = availability.0.borrow();
        let votes = epoch
            .votes
            .get(&("wan".to_owned(), "ipv4".to_owned()))
            .unwrap();
        assert_eq!(votes.get(&ip("1.1.1.1")), Some(&true));
    }

    #[test]
    fn resolve_path_attributes_default_egress_votes_to_resolved_path() {
        let availability = Availability::default();
        let mut epoch = Epoch::default();
        epoch.index = 1;
        epoch
            .votes
            .insert((String::new(), "ipv4".to_owned()), BTreeMap::new());
        epoch.votes.insert(
            ("wan".to_owned(), "ipv4".to_owned()),
            BTreeMap::from([(ip("8.8.8.8"), false)]),
        );
        availability.0.replace(epoch);

        let target = probe_target("auto4", "", "ipv4", true);
        availability.resolve_path(&target.family, "wan");
        let mut resolved = target.clone();
        resolved.path = "wan".to_owned();
        availability.record(&resolved, 15_000, "1.1.1.1", "success");

        let epoch = availability.0.borrow();
        assert!(
            !epoch
                .votes
                .contains_key(&(String::new(), "ipv4".to_owned()))
        );
        let votes = epoch
            .votes
            .get(&("wan".to_owned(), "ipv4".to_owned()))
            .unwrap();
        assert_eq!(votes.get(&ip("1.1.1.1")), Some(&true));
        assert_eq!(votes.get(&ip("8.8.8.8")), Some(&false));
    }

    #[test]
    fn invalidate_clears_votes_after_route_change() {
        let availability = Availability::default();
        let mut epoch = Epoch::default();
        epoch.index = 1;
        epoch
            .votes
            .insert(("wan".to_owned(), "ipv4".to_owned()), BTreeMap::new());
        epoch
            .votes
            .insert(("wan".to_owned(), "ipv6".to_owned()), BTreeMap::new());
        availability.0.replace(epoch);
        let v4 = probe_target("wan4", "wan", "ipv4", true);
        let v6 = probe_target("wan6", "wan", "ipv6", true);
        availability.record(&v4, 15_000, "1.1.1.1", "success");
        availability.record(&v4, 15_000, "8.8.8.8", "success");
        availability.record(&v6, 15_000, "2606:4700::1111", "timeout");

        availability.invalidate();

        let epoch = availability.0.borrow();
        assert_eq!(epoch.votes.len(), 2);
        assert!(epoch.votes.values().all(|votes| votes.is_empty()));
        drop(epoch);

        availability.record(&v4, 15_000, "1.1.1.1", "timeout");
        let epoch = availability.0.borrow();
        let votes = epoch
            .votes
            .get(&("wan".to_owned(), "ipv4".to_owned()))
            .unwrap();
        assert_eq!(votes.len(), 1);
        assert_eq!(votes.get(&ip("1.1.1.1")), Some(&false));
    }

    #[tokio::test]
    async fn run_emits_available_unavailable_unknown_and_skips_disabled() {
        let mut modulo = now() % 10_000;
        if modulo > 8_500 {
            tokio::time::sleep(Duration::from_millis(10_000 - modulo + 50)).await;
            modulo = now() % 10_000;
        }
        if modulo < 100 {
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        let targets = vec![
            probe_target("wan4", "wan", "ipv4", true),
            probe_target("wan6", "wan", "ipv6", true),
            probe_target("lan4", "lan", "ipv4", true),
            probe_target("backup4", "backup", "ipv4", true),
            probe_target("off4", "off", "ipv4", false),
        ];
        let availability = Availability::default();
        let queue = Queue::new(1_048_576);
        let remaining = 10_000 - (now() % 10_000);
        let run = availability.run(&targets, 9, &queue);
        let driver = async {
            tokio::time::sleep(Duration::from_millis(80)).await;
            let at = now();
            availability.record(&targets[0], at, "1.1.1.1", "success");
            availability.record(&targets[0], at, "8.8.8.8", "success");
            availability.record(&targets[0], at, "1.1.1.1", "timeout");
            availability.record(&targets[1], at, "2606:4700::1111", "timeout");
            availability.record(&targets[1], at, "2001:4860::8888", "unreachable");
            availability.record(&targets[2], at, "1.1.1.1", "success");
            availability.record(&targets[2], at, "8.8.8.8", "timeout");
            availability.record(&targets[3], at, "1.1.1.1", "success");
            availability.record(&targets[4], at, "1.1.1.1", "success");
        };
        let waited = tokio::time::timeout(Duration::from_millis(remaining + 1_000), async {
            tokio::join!(run, driver)
        })
        .await;
        assert!(waited.is_err(), "run loop should remain active");

        let pending = queue.pending();
        assert_eq!(pending.len(), 4);
        let find = |path: &str, family: &str| {
            pending
                .iter()
                .find(|o| o.path == path && o.family == family)
                .unwrap_or_else(|| panic!("missing {path}/{family}"))
        };
        let available = find("wan", "ipv4");
        assert_eq!(available.config_revision, 9);
        assert_eq!(available.observed_at_ms % 10_000, 9_999);
        let metrics = available.metrics.as_ref().unwrap();
        assert_eq!(metrics.eligible, 1);
        assert_eq!(metrics.observed, 1);
        assert_eq!(metrics.excluded, 0);
        assert_eq!(metrics.attempts, 1);
        assert_eq!(metrics.successes, 1);
        match &available.detail {
            Some(Detail::Coverage(coverage)) => {
                assert_eq!(coverage.reasons, vec!["wan_available".to_owned()]);
            }
            other => panic!("unexpected detail {other:?}"),
        }

        let unavailable = find("wan", "ipv6");
        let metrics = unavailable.metrics.as_ref().unwrap();
        assert_eq!(metrics.observed, 1);
        assert_eq!(metrics.excluded, 0);
        assert_eq!(metrics.attempts, 1);
        assert_eq!(metrics.successes, 0);
        match &unavailable.detail {
            Some(Detail::Coverage(coverage)) => {
                assert_eq!(coverage.reasons, vec!["wan_unavailable".to_owned()]);
            }
            other => panic!("unexpected detail {other:?}"),
        }

        for (path, family) in [("lan", "ipv4"), ("backup", "ipv4")] {
            let unknown = find(path, family);
            let metrics = unknown.metrics.as_ref().unwrap();
            assert_eq!(metrics.observed, 0);
            assert_eq!(metrics.excluded, 1);
            assert_eq!(metrics.attempts, 0);
            assert_eq!(metrics.successes, 0);
            match &unknown.detail {
                Some(Detail::Coverage(coverage)) => {
                    assert_eq!(coverage.reasons, vec!["wan_unknown".to_owned()]);
                }
                other => panic!("unexpected detail {other:?}"),
            }
        }
        assert!(!pending.iter().any(|o| o.path == "off"));
    }
}
