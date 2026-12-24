use super::{
    availability::Availability,
    config::NetworkQualityLocalConfig,
    interface::Sampler,
    probe,
    runtime::{Applied, drain, jitter, now},
    status,
    transport::Queue,
};
use futures_util::future::join_all;
use netqmon_protocol::{
    quality::LATENCY_BOUNDS_US,
    v1::{
        ActiveProbeWindow, QualityCoverage, QualityMetrics, QualityObservation, QualityTarget,
        quality_observation::Detail,
    },
};
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    time::{Duration, Instant},
};
use tokio::sync::{Semaphore, watch};

pub(crate) fn doctor(local: &NetworkQualityLocalConfig) {
    println!(
        "quality methods=icmp,tcp,dns,https icmp_v4_permission={} icmp_v6_permission={} queue_max_bytes={}",
        probe::icmp_socket(true).is_ok(),
        probe::icmp_socket(false).is_ok(),
        local.queue_max_bytes.unwrap_or(1_048_576)
    );
    if let Some(live) = status::read() {
        print!("quality runtime {live}");
    } else {
        println!("quality queue_drops=unknown (offline)");
    }
    println!(
        "quality local {}",
        status::describe(&local.effective_config(None, &[]))
    );
}
struct Budget {
    tokens: f64,
    at: Instant,
}
impl Budget {
    fn take(&mut self) -> bool {
        self.tokens = (self.tokens + self.at.elapsed().as_secs_f64() * 8.).min(4.);
        self.at = Instant::now();
        if self.tokens < 1. {
            return false;
        }
        self.tokens -= 1.;
        true
    }
}
struct Scheduler<'a> {
    local: &'a NetworkQualityLocalConfig,
    queue: &'a Queue,
    concurrency: Semaphore,
    budget: RefCell<Budget>,
    availability: Availability,
    route_generation: Cell<u64>,
    paths: RefCell<Vec<(bool, String, Option<std::net::IpAddr>, u32)>>,
    due: RefCell<BTreeMap<String, (QualityTarget, Instant)>>,
}
impl Scheduler<'_> {
    async fn stream(&self, slot: usize, t: &QualityTarget) {
        let stagger = Instant::now() + Duration::from_millis(slot as u64 * 125);
        let due = self
            .due
            .borrow()
            .get(&t.id)
            .map_or(stagger, |(_, at)| stagger.max(*at));
        tokio::time::sleep_until(due.into()).await;
        let mut previous = None;
        loop {
            let start = Instant::now();
            let route = self.route_generation.get();
            let wall = now();
            let interval = jitter(t.interval_seconds.into())
                .max(Duration::from_secs(if t.method == "icmp" { 2 } else { 10 }));
            self.due
                .borrow_mut()
                .insert(t.id.clone(), (t.clone(), start + interval));
            let mut w = ActiveProbeWindow {
                target_id: t.id.clone(),
                method: t.method.clone(),
                ..Default::default()
            };
            let default = {
                let paths = self.paths.borrow();
                let mut matches = paths.iter().filter(|(v4, name, _, _)| {
                    *v4 == (t.family == "ipv4") && (t.path.is_empty() || *name == t.path)
                });
                matches
                    .next()
                    .filter(|a| matches.next().is_none_or(|b| a.3 != b.3))
                    .cloned()
            };
            let path = default
                .as_ref()
                .map_or_else(|| t.path.clone(), |v| v.1.clone());
            let mut resolved = t.clone();
            let gateway = default.and_then(|v| v.2);
            if t.host == "upstream-gateway.invalid" && gateway.is_some() {
                resolved.path.clone_from(&path);
            }
            let latency = if let Some(_slot) = self
                .concurrency
                .try_acquire()
                .ok()
                .filter(|_| self.budget.borrow_mut().take())
            {
                probe::run(self.local, &resolved, gateway, &mut w).await
            } else {
                w.outcome = "skipped_budget".into();
                None
            };
            let counted = matches!(
                w.outcome.as_str(),
                "success" | "timeout" | "refused" | "unreachable" | "invalid_response"
            );
            let mut m = QualityMetrics {
                attempts: counted.into(),
                successes: latency.is_some().into(),
                timeouts: u64::from(w.outcome == "timeout"),
                eligible: 1,
                observed: counted.into(),
                excluded: u64::from(!counted),
                ..Default::default()
            };
            let at = now();
            let elapsed = u64::try_from(start.elapsed().as_millis()).unwrap_or_default();
            let stable = at.abs_diff(wall.saturating_add(elapsed)) < 1000
                && route == self.route_generation.get();
            if stable {
                if t.path.is_empty() {
                    self.availability.resolve_path(&t.family, &path);
                    resolved.path.clone_from(&path);
                }
                if !path.is_empty() {
                    self.availability
                        .record(&resolved, at, &w.address, &w.outcome);
                }
            }
            if let Some(us) = latency {
                m.latency_count = 1;
                m.latency_sum_us = us;
                m.latency_min_us = us;
                m.latency_max_us = us;
                m.histogram_schema = 1;
                m.histogram = vec![0; LATENCY_BOUNDS_US.len() + 1];
                m.histogram[LATENCY_BOUNDS_US.partition_point(|v| *v < us)] = 1;
                if let Some((address, last, last_route)) = previous
                    && stable
                    && route == last_route
                    && address == w.address
                    && t.method == "icmp"
                {
                    m.jitter_count = 1;
                    m.jitter_sum_us = us.abs_diff(last);
                }
                previous = stable.then(|| (w.address.clone(), us, route));
            } else {
                previous = None;
            }
            self.queue.push(&QualityObservation {
                observed_at_ms: at,
                path,
                family: t.family.clone(),
                metrics: Some(m),
                detail: Some(Detail::Active(w)),
                ..Default::default()
            });
            tokio::time::sleep_until((start + interval).into()).await;
        }
    }
    async fn collect(
        &self,
        applied: &Applied,
        current: &watch::Receiver<Applied>,
        sampler: &mut Sampler,
    ) {
        loop {
            let rows = {
                let latest = current.borrow();
                if latest.settings != applied.settings {
                    return;
                }
                drain(&latest)
            };
            for mut o in rows {
                if let Some(name) = o
                    .path
                    .strip_prefix("if-")
                    .and_then(|i| i.parse().ok())
                    .and_then(|index| sampler.path_for_ifindex(index))
                {
                    o.path = name.to_owned();
                }
                self.queue.push(&o);
            }
            match sampler.sample(self.local.allowed_wans.as_deref()).await {
                Ok(rows) => {
                    if self.route_generation.get() != sampler.route_generation()
                        && !self.paths.borrow().is_empty()
                    {
                        self.availability.invalidate();
                        for (_, name, _, _) in &sampler.paths {
                            self.queue.push(&QualityObservation {
                                observed_at_ms: now(),
                                path: name.clone(),
                                detail: Some(Detail::Coverage(QualityCoverage {
                                    reasons: vec!["route_change".into()],
                                    ..Default::default()
                                })),
                                ..Default::default()
                            });
                        }
                    }
                    self.route_generation.set(sampler.route_generation());
                    self.paths.replace(sampler.paths.clone());
                    for o in rows {
                        self.queue.push(&o);
                    }
                }
                Err(_) => {
                    self.availability.invalidate();
                    sampler.invalidate();
                    self.paths.borrow_mut().clear();
                    self.route_generation.set(sampler.route_generation());
                    self.queue.push(&QualityObservation {
                        observed_at_ms: now(),
                        detail: Some(Detail::Coverage(QualityCoverage {
                            reasons: vec!["netlink_unavailable".into()],
                            ..Default::default()
                        })),
                        ..Default::default()
                    });
                }
            }
            tokio::time::sleep(Duration::from_secs(
                self.local.interface_interval_seconds.unwrap_or(5),
            ))
            .await;
        }
    }
}
pub(super) async fn run(
    local: &NetworkQualityLocalConfig,
    mut rx: watch::Receiver<Applied>,
    queue: &Queue,
) {
    let scheduler = Scheduler {
        local,
        queue,
        concurrency: Semaphore::new(local.max_concurrent_probes.unwrap_or(4)),
        availability: Availability::default(),
        route_generation: Cell::new(0),
        paths: RefCell::default(),
        due: RefCell::default(),
        budget: RefCell::new(Budget {
            tokens: 4.,
            at: Instant::now(),
        }),
    };
    let mut sampler = Sampler::default();
    let current = rx.clone();
    let mut previous = None;
    loop {
        let applied = rx.borrow_and_update().clone();
        let s = &applied.settings;
        let changed = previous.replace(s.clone()).is_some_and(|old| old != *s);
        // Probe settings do not break continuity of the kernel link counters.
        // The sampler detects route, device and counter resets independently.
        if !s.enabled {
            sampler.invalidate();
            scheduler.paths.borrow_mut().clear();
            scheduler.route_generation.set(sampler.route_generation());
        }
        scheduler
            .due
            .borrow_mut()
            .retain(|_, (target, _)| s.targets.contains(target));
        crate::quality_passive::apply_mode(
            s.passive_enabled,
            s.deep_enabled,
            s.retransmission_enabled,
            changed,
        );
        let streams = s
            .targets
            .iter()
            .filter(|t| t.enabled && s.active_enabled)
            .enumerate()
            .map(|(slot, t)| scheduler.stream(slot, t));
        tokio::select! {
            biased;
            result = rx.wait_for(|next| next.settings != *s) => if result.is_err() { return; },
            () = scheduler.availability.run(&s.targets, queue), if s.active_enabled => {},
            () = status::report(s, queue) => {},
            () = scheduler.collect(&applied, &current, &mut sampler), if s.enabled => {},
            _ = join_all(streams), if s.active_enabled && s.targets.iter().any(|t| t.enabled) => {},
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "scheduler_active_tests.rs"]
mod active_tests;

#[cfg(test)]
mod tests {
    use super::{Budget, Scheduler};
    use crate::quality::{
        availability::Availability, config::NetworkQualityLocalConfig, transport::Queue,
    };
    use netqmon_protocol::v1::{QualityTarget, quality_observation::Detail};
    use std::{
        cell::{Cell, RefCell},
        time::{Duration, Instant},
    };
    use tokio::sync::Semaphore;

    #[test]
    fn budget_refills_at_eight_per_second_and_caps_at_four() {
        let mut budget = Budget {
            tokens: 4.0,
            at: Instant::now(),
        };
        for _ in 0..4 {
            assert!(budget.take());
        }
        assert!(!budget.take());

        budget.tokens = 0.0;
        budget.at = Instant::now().checked_sub(Duration::from_secs(10)).unwrap();
        for _ in 0..4 {
            assert!(budget.take());
        }
        assert!(!budget.take());
    }

    #[tokio::test]
    #[ignore = "requires isolated Linux netlink access and a stable loopback interface"]
    async fn interface_baseline_survives_probe_settings_change() {
        let local = NetworkQualityLocalConfig {
            allowed_wans: Some(vec!["lo".into()]),
            interface_interval_seconds: Some(30),
            ..Default::default()
        };
        let mut applied = super::Applied::default();
        applied.settings.enabled = true;
        let (tx, rx) = tokio::sync::watch::channel(applied.clone());
        let queue = Queue::new(64 * 1024);
        let check = async {
            loop {
                let mut generations = Vec::new();
                tokio::time::sleep(Duration::from_millis(20)).await;
                let links = queue.pending().into_iter().filter_map(|o| match o.detail {
                    Some(Detail::Interface(w)) if o.path == "lo" => Some(w),
                    _ => None,
                });
                for w in links {
                    assert_ne!(w.kind, "noqueue");
                    if w.kind.is_empty() {
                        generations.push((w.generation, w.rx_bps));
                    }
                }
                if generations.len() == 1 && !applied.settings.active_enabled {
                    applied.settings.active_enabled = true;
                    tx.send(applied.clone()).unwrap();
                }
                if generations.len() >= 2 {
                    assert_eq!(generations[0].0, generations[1].0);
                    assert!(generations[1].1.is_some());
                    break;
                }
            }
        };
        tokio::select! {
            () = super::run(&local, rx, &queue) => panic!("scheduler stopped early"),
            result = tokio::time::timeout(Duration::from_secs(3), check) => result.unwrap(),
        }
    }

    #[tokio::test]
    async fn stream_records_skipped_budget_without_probing() {
        let local = NetworkQualityLocalConfig::default();
        let queue = Queue::new(1024);
        let scheduler = Scheduler {
            local: &local,
            queue: &queue,
            concurrency: Semaphore::new(4),
            budget: RefCell::new(Budget {
                tokens: 0.0,
                at: Instant::now(),
            }),
            availability: Availability::default(),
            route_generation: Cell::new(0),
            paths: RefCell::default(),
            due: RefCell::default(),
        };
        let target = QualityTarget {
            id: "t".to_owned(),
            label: "probe".to_owned(),
            host: "1.1.1.1".to_owned(),
            family: "ipv4".to_owned(),
            method: "tcp".to_owned(),
            port: 443,
            path: "wan".to_owned(),
            interval_seconds: 10,
            timeout_ms: 200,
            enabled: true,
            confirmed: true,
        };
        let stream = scheduler.stream(0, &target);
        assert!(
            tokio::time::timeout(Duration::from_millis(150), stream)
                .await
                .is_err()
        );
        assert!(scheduler.due.borrow().contains_key("t"));
        let pending = queue.pending();
        assert_eq!(pending.len(), 1);
        let observation = &pending[0];
        assert_eq!(observation.path, "wan");
        assert_eq!(observation.family, "ipv4");
        let metrics = observation.metrics.as_ref().unwrap();
        assert_eq!(metrics.eligible, 1);
        assert_eq!(metrics.attempts, 0);
        assert_eq!(metrics.observed, 0);
        assert_eq!(metrics.excluded, 1);
        assert_eq!(metrics.successes, 0);
        match &observation.detail {
            Some(Detail::Active(window)) => {
                assert_eq!(window.target_id, "t");
                assert_eq!(window.method, "tcp");
                assert_eq!(window.outcome, "skipped_budget");
            }
            other => panic!("unexpected detail {other:?}"),
        }
    }

    #[tokio::test]
    async fn stream_reports_local_error_without_outbound_route_for_gateway_preset() {
        let local = NetworkQualityLocalConfig::default();
        let queue = Queue::new(1024);
        let scheduler = Scheduler {
            local: &local,
            queue: &queue,
            concurrency: Semaphore::new(4),
            budget: RefCell::new(Budget {
                tokens: 4.0,
                at: Instant::now(),
            }),
            availability: Availability::default(),
            route_generation: Cell::new(0),
            paths: RefCell::default(),
            due: RefCell::default(),
        };
        assert!(scheduler.paths.borrow().is_empty());
        let target = QualityTarget {
            id: "gateway".to_owned(),
            label: "gateway".to_owned(),
            host: "upstream-gateway.invalid".to_owned(),
            family: "ipv4".to_owned(),
            method: "icmp".to_owned(),
            port: 0,
            path: "wan".to_owned(),
            interval_seconds: 10,
            timeout_ms: 200,
            enabled: true,
            confirmed: true,
        };
        let stream = scheduler.stream(0, &target);
        assert!(
            tokio::time::timeout(Duration::from_millis(150), stream)
                .await
                .is_err()
        );
        let pending = queue.pending();
        assert_eq!(pending.len(), 1);
        let observation = &pending[0];
        assert_eq!(observation.path, "wan");
        assert_eq!(observation.family, "ipv4");
        let metrics = observation.metrics.as_ref().unwrap();
        assert_eq!(metrics.eligible, 1);
        assert_eq!(metrics.attempts, 0);
        assert_eq!(metrics.observed, 0);
        assert_eq!(metrics.excluded, 1);
        assert_eq!(metrics.successes, 0);
        match &observation.detail {
            Some(Detail::Active(window)) => {
                assert_eq!(window.target_id, "gateway");
                assert_eq!(window.method, "icmp");
                assert_eq!(window.outcome, "local_error");
                assert!(window.address.is_empty());
                assert!(window.total_us.is_some());
                assert!(window.connect_us.is_none());
            }
            other => panic!("unexpected detail {other:?}"),
        }
    }

    #[tokio::test]
    async fn grant_rotation_unchanged_settings_keeps_in_flight_probe() {
        use super::run;
        use crate::quality::runtime::Applied;
        use hickory_proto::{
            op::{Message, MessageType, Query, ResponseCode},
            rr::{Name, RecordType},
        };
        use netqmon_protocol::v1::QualitySettings;
        use tokio::{
            net::UdpSocket,
            sync::{oneshot, watch},
        };

        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = u32::from(server.local_addr().unwrap().port());
        let (queried_tx, queried_rx) = oneshot::channel();
        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let (n, peer) = server.recv_from(&mut buf).await.unwrap();
            let query = Message::from_vec(&buf[..n]).unwrap();
            let _ = queried_tx.send(());
            tokio::time::sleep(Duration::from_millis(150)).await;
            let mut response = Message::new();
            response
                .set_id(query.id())
                .set_message_type(MessageType::Response)
                .set_op_code(query.op_code())
                .set_recursion_desired(query.recursion_desired())
                .set_recursion_available(true)
                .set_response_code(ResponseCode::ServFail)
                .add_query(Query::query(Name::root(), RecordType::NS));
            let bytes = response.to_vec().unwrap();
            server.send_to(&bytes, peer).await.unwrap();
        });
        let local = NetworkQualityLocalConfig {
            allowlist: Some(vec!["127.0.0.1".parse().unwrap()]),
            ..Default::default()
        };
        let settings = QualitySettings {
            enabled: false,
            passive_enabled: false,
            active_enabled: true,
            targets: vec![QualityTarget {
                id: "dns-udp".to_owned(),
                label: "local dns".to_owned(),
                host: "127.0.0.1".to_owned(),
                family: "ipv4".to_owned(),
                method: "dns".to_owned(),
                port,
                path: String::new(),
                interval_seconds: 10,
                timeout_ms: 2000,
                enabled: true,
                confirmed: true,
            }],
            ..Default::default()
        };
        let applied = Applied {
            settings: settings.clone(),
            grant_id: "grant-1".to_owned(),
        };
        let (tx, rx) = watch::channel(applied.clone());
        let queue = Queue::new(4096);
        let scheduler = run(&local, rx, &queue);
        tokio::pin!(scheduler);
        let scenario = async {
            tokio::time::timeout(Duration::from_secs(2), queried_rx)
                .await
                .expect("scheduler did not start the local UDP probe")
                .expect("probe query notification dropped");
            let rotated = Applied {
                grant_id: "grant-2".to_owned(),
                ..applied.clone()
            };
            tx.send_replace(rotated.clone());
            assert!(*tx.borrow() == rotated);
            assert!(tx.borrow().settings == applied.settings);

            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                if queue
                    .pending()
                    .iter()
                    .any(|o| matches!(o.detail.as_ref(), Some(Detail::Active(_))))
                {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "grant rotation cancelled the in-flight probe"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let active: Vec<_> = queue
                .pending()
                .into_iter()
                .filter(|o| matches!(o.detail.as_ref(), Some(Detail::Active(_))))
                .collect();
            assert_eq!(active.len(), 1);
            let observation = active.first().unwrap();
            assert_eq!(observation.family, "ipv4");
            let metrics = observation.metrics.as_ref().expect("probe metrics");
            assert_eq!(metrics.attempts, 1);
            assert_eq!(metrics.successes, 1);
            assert_eq!(metrics.timeouts, 0);
            match observation.detail.as_ref() {
                Some(Detail::Active(window)) => {
                    assert_eq!(window.target_id, "dns-udp");
                    assert_eq!(window.method, "dns");
                    assert_eq!(window.outcome, "success");
                    assert_eq!(window.address, "127.0.0.1");
                    assert!(window.dns_us.is_some());
                }
                other => panic!("unexpected detail {other:?}"),
            }
            assert_eq!(
                queue
                    .pending()
                    .into_iter()
                    .filter(|o| matches!(o.detail.as_ref(), Some(Detail::Active(_))))
                    .count(),
                1
            );
        };
        tokio::select! {
            () = &mut scheduler => panic!("scheduler exited after grant rotation"),
            () = scenario => {}
        }
        tokio::time::timeout(Duration::from_secs(1), server_task)
            .await
            .expect("local UDP server task should finish")
            .unwrap();
    }
}
