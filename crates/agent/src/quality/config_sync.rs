use super::{
    config::NetworkQualityLocalConfig,
    runtime::{Applied, jitter},
    transport::{Failure, Session},
};
use netqmon_protocol::{
    quality::{CONFIG_LIMIT, VERSION, settings_hash, valid_id, validate_settings},
    v1::{
        QualityConfigAck, QualityConfigSnapshot, QualityConfigSyncRequest,
        QualityConfigSyncResponse, QualityFeatureGrant,
    },
};
use prost::Message;
use std::time::{Duration, Instant};
use tokio::sync::watch;

#[derive(Default)]
struct State {
    snapshot: Option<(QualityConfigSnapshot, Instant)>,
    grant: Option<(QualityFeatureGrant, Instant)>,
    generation: u64,
    offload_unsafe: bool,
    rejection: Option<&'static str>,
}
impl State {
    fn accept(
        &mut self,
        r: QualityConfigSyncResponse,
        session: &Session<'_>,
        start: Instant,
    ) -> Result<(), &'static str> {
        if r.gateway_id != session.gateway
            || r.stream_id != session.stream
            || r.quality_protocol_version != VERSION
        {
            return Err("identity_mismatch");
        }
        let snap = r.snapshot.ok_or("missing_snapshot")?;
        let desired = snap.desired.as_ref().ok_or("missing_desired")?;
        if !valid_id(&snap.config_epoch) || settings_hash(desired) != snap.hash {
            return Err("invalid_snapshot");
        }
        validate_settings(desired)?;
        if let Some((prev, _)) = &self.snapshot {
            if snap.config_epoch != prev.config_epoch {
                return Err("epoch_changed");
            }
            if snap.revision < prev.revision
                || snap.revision == prev.revision && snap.hash != prev.hash
            {
                return Err("revision_conflict");
            }
        }
        let grant = if let Some(g) = r.grant {
            if g.revision != snap.revision
                || g.generation < self.generation
                || !valid_id(&g.grant_id)
                || g.ttl_ms > 300_000
            {
                return Err("invalid_grant");
            }
            self.generation = g.generation;
            let deadline = start + Duration::from_millis(g.ttl_ms);
            Some((g, deadline))
        } else {
            None
        };
        self.grant = grant;
        self.snapshot = Some((snap, start + Duration::from_secs(86_400)));
        Ok(())
    }
    fn apply(
        &self,
        local: &NetworkQualityLocalConfig,
        tx: &watch::Sender<Applied>,
    ) -> QualityConfigAck {
        let now = Instant::now();
        let current = self
            .snapshot
            .as_ref()
            .filter(|(_, end)| *end > now)
            .map(|(s, _)| s);
        let grant = self
            .grant
            .as_ref()
            .filter(|(_, end)| *end > now && current.is_some())
            .map(|(g, _)| g);
        let desired = current.and_then(|s| s.desired.as_ref());
        let mut settings = local.effective_config(
            desired,
            grant.map_or(&[], |g| g.allowed_features.as_slice()),
        );
        let mut reasons = vec![];
        if settings.passive_enabled
            && !crate::quality_passive::AVAILABLE.load(std::sync::atomic::Ordering::Acquire)
        {
            settings.passive_enabled = false;
            settings.deep_enabled = false;
            settings.retransmission_enabled = false;
            reasons.push("passive_unavailable".into());
        }
        if self.offload_unsafe
            && (settings.retransmission_enabled
                || desired.is_some_and(|d| d.retransmission_enabled))
            && settings.deep_enabled
        {
            settings.retransmission_enabled = false;
            reasons.push("retransmission_unavailable".into());
        }
        let status = if let Some(reason) = self.rejection {
            reasons.push(reason.into());
            "rejected"
        } else if local.remote_config_enabled == Some(false) {
            "local_disabled"
        } else if let Some(d) = desired {
            if d == &settings {
                "applied"
            } else {
                if grant.is_none()
                    && (d.deep_enabled || d.retransmission_enabled || d.congestion_enabled)
                {
                    reasons.push("license_expired".into());
                }
                if reasons.is_empty() {
                    reasons.push("local_limit".into());
                }
                "partial"
            }
        } else {
            "pending"
        };
        let applied = Applied {
            settings: settings.clone(),
            revision: current.map_or(0, |s| s.revision),
            grant_id: grant.map_or_else(String::new, |g| g.grant_id.clone()),
        };
        if *tx.borrow() != applied {
            tx.send_replace(applied);
        }
        let mut ack = QualityConfigAck {
            effective: Some(settings),
            status: status.into(),
            reasons,
            ..Default::default()
        };
        if let Some((s, _)) = &self.snapshot {
            ack.config_epoch.clone_from(&s.config_epoch);
            ack.hash.clone_from(&s.hash);
            ack.revision = s.revision;
        }
        ack
    }
    fn expiry(&self) -> Instant {
        let now = Instant::now();
        [
            self.snapshot.as_ref().map(|(_, end)| *end),
            self.grant.as_ref().map(|(_, end)| *end),
        ]
        .into_iter()
        .flatten()
        .filter(|end| *end > now)
        .min()
        .unwrap_or(now + Duration::from_secs(86_400))
    }
}
fn offload_unsafe() -> bool {
    !crate::quality_passive::RETRANSMISSION_AVAILABLE.load(std::sync::atomic::Ordering::Acquire)
        || !crate::linux::network::flow_offloading_disabled()
}

async fn monitor_offload(
    state: &mut State,
    local: &NetworkQualityLocalConfig,
    tx: &watch::Sender<Applied>,
) {
    loop {
        tokio::time::sleep(Duration::from_secs(10)).await;
        if !state.offload_unsafe && tx.borrow().settings.retransmission_enabled && offload_unsafe()
        {
            state.offload_unsafe = true;
            state.apply(local, tx);
        }
    }
}

pub(super) async fn run(
    session: &Session<'_>,
    local: &NetworkQualityLocalConfig,
    tx: watch::Sender<Applied>,
) {
    let mut state = State::default();
    let mut delay = 30;
    loop {
        state.offload_unsafe = offload_unsafe();
        let mut capabilities = vec![
            "tcp".to_owned(),
            "dns".into(),
            "https".into(),
            "netlink".into(),
        ];
        for (ipv4, name) in [(true, "icmp_v4"), (false, "icmp_v6")] {
            if super::probe::icmp_socket(ipv4).is_ok() {
                capabilities.push(name.into());
            }
        }
        if crate::quality_passive::AVAILABLE.load(std::sync::atomic::Ordering::Acquire) {
            if !state.offload_unsafe {
                capabilities.push("retransmission".into());
            }
            capabilities.extend(["passive_tcp".into(), "passive_dns".into(), "deep".into()]);
        }
        for (name, enabled) in [
            ("local_deep", local.deep_enabled),
            ("local_retransmission", local.retransmission_enabled),
            ("local_congestion", local.congestion_enabled),
            ("local_enabled", local.enabled),
        ] {
            if enabled == Some(true) {
                capabilities.push(name.into());
            }
        }
        let request = QualityConfigSyncRequest {
            gateway_id: session.gateway.clone(),
            stream_id: session.stream.clone(),
            quality_protocol_version: VERSION,
            capabilities,
            ack: Some(state.apply(local, &tx)),
            locked_fields: local.locks(),
        };
        let bytes = request.encode_to_vec();
        if bytes.len() > CONFIG_LIMIT {
            return;
        }
        let start = Instant::now();
        let expires = state.expiry();
        let result = tokio::select! {
            r = session.post("/v1/agent/quality/config/sync", &bytes, None, false) => r,
            () = tokio::time::sleep_until(expires.into()) => continue,
            () = monitor_offload(&mut state, local, &tx) => unreachable!(),
        };
        let mut sleep = match result {
            Ok(body) => {
                let accepted = QualityConfigSyncResponse::decode(body.as_slice())
                    .map_err(|_| "invalid_response")
                    .and_then(|r| state.accept(r, session, start));
                state.rejection = accepted.err();
                if state.rejection.is_some() {
                    delay = (delay * 2).min(900);
                } else {
                    delay = 30;
                }
                jitter(delay)
            }
            Err(Failure::Old) => Duration::from_secs(900),
            Err(Failure::RetryAfter(wait)) => wait,
            Err(Failure::Retry | Failure::Rejected) => {
                delay = (delay * 2).min(900);
                jitter(delay)
            }
        };
        state.offload_unsafe = offload_unsafe();
        state.apply(local, &tx);
        sleep = sleep.min(Duration::from_secs(900));
        let wake = (Instant::now() + sleep).min(state.expiry());
        tokio::select! {
            () = tokio::time::sleep_until(wake.into()) => {},
            () = monitor_offload(&mut state, local, &tx) => unreachable!(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::State;
    use crate::{
        quality::{config::NetworkQualityLocalConfig, runtime::Applied, transport::Session},
        transport::Credentials,
    };
    use netqmon_protocol::{
        quality::{VERSION, settings_hash},
        v1::{
            QualityConfigSnapshot, QualityConfigSyncResponse, QualityFeatureGrant, QualitySettings,
            QualityTarget,
        },
    };
    use std::{
        cell::RefCell,
        time::{Duration, Instant},
    };
    use tokio::sync::watch;

    fn target(id: &str, host: &str, family: &str) -> QualityTarget {
        QualityTarget {
            id: id.to_owned(),
            label: "probe".to_owned(),
            host: host.to_owned(),
            family: family.to_owned(),
            method: "tcp".to_owned(),
            port: 443,
            path: "wan".to_owned(),
            interval_seconds: 10,
            timeout_ms: 200,
            enabled: true,
            confirmed: true,
        }
    }

    fn basic_desired() -> QualitySettings {
        QualitySettings {
            enabled: true,
            passive_enabled: true,
            ..Default::default()
        }
    }

    fn deep_desired() -> QualitySettings {
        QualitySettings {
            enabled: true,
            passive_enabled: true,
            deep_enabled: true,
            ..Default::default()
        }
    }

    fn pro_desired() -> QualitySettings {
        QualitySettings {
            enabled: true,
            passive_enabled: true,
            active_enabled: true,
            deep_enabled: true,
            retransmission_enabled: true,
            congestion_enabled: true,
            targets: vec![target("pub", "1.1.1.1", "ipv4")],
            ..Default::default()
        }
    }

    fn snapshot(epoch: &str, revision: u64, desired: &QualitySettings) -> QualityConfigSnapshot {
        QualityConfigSnapshot {
            config_epoch: epoch.to_owned(),
            revision,
            hash: settings_hash(desired),
            desired: Some(desired.clone()),
        }
    }

    fn grant(revision: u64, generation: u64, features: &[&str]) -> QualityFeatureGrant {
        QualityFeatureGrant {
            grant_id: "grant-1".to_owned(),
            generation,
            ttl_ms: 60_000,
            allowed_features: features.iter().map(|value| (*value).to_owned()).collect(),
            revision,
        }
    }

    fn sync_response(
        gateway: &str,
        stream: &str,
        version: u32,
        snapshot: Option<QualityConfigSnapshot>,
        grant: Option<QualityFeatureGrant>,
    ) -> QualityConfigSyncResponse {
        QualityConfigSyncResponse {
            gateway_id: gateway.to_owned(),
            stream_id: stream.to_owned(),
            quality_protocol_version: version,
            snapshot,
            grant,
        }
    }

    fn test_session<'a>(
        client: &'a reqwest::Client,
        credentials: &watch::Receiver<Option<Credentials>>,
    ) -> Session<'a> {
        Session {
            client,
            url: "http://127.0.0.1:1",
            credentials: credentials.clone(),
            rejected: RefCell::new(None),
            gateway: "gw".to_owned(),
            stream: "stream".to_owned(),
        }
    }

    #[test]
    fn accepts_snapshot_and_grant_and_tracks_high_water_mark() {
        let client = reqwest::Client::new();
        let (_tx, rx) = watch::channel(None::<Credentials>);
        let session = test_session(&client, &rx);
        let desired = deep_desired();
        let start = Instant::now();
        let mut state = State::default();
        let response = sync_response(
            "gw",
            "stream",
            VERSION,
            Some(snapshot("epoch-1", 3, &desired)),
            Some(grant(3, 5, &["deep"])),
        );
        assert_eq!(state.accept(response, &session, start), Ok(()));
        assert_eq!(state.generation, 5);
        assert!(state.snapshot.is_some());
        assert!(state.grant.is_some());

        let response = sync_response(
            "gw",
            "stream",
            VERSION,
            Some(snapshot("epoch-1", 3, &desired)),
            None,
        );
        assert_eq!(state.accept(response, &session, start), Ok(()));
        assert!(state.grant.is_none());
        assert_eq!(state.generation, 5);
        let mut next = desired.clone();
        next.upload_bps = 1000;
        let response = sync_response(
            "gw",
            "stream",
            VERSION,
            Some(snapshot("epoch-1", 4, &next)),
            Some(grant(4, 5, &["deep"])),
        );
        assert_eq!(state.accept(response, &session, start), Ok(()));
        assert_eq!(state.snapshot.as_ref().unwrap().0.revision, 4);
    }

    #[test]
    fn rejects_identity_snapshot_hash_and_settings_errors() {
        let client = reqwest::Client::new();
        let (_tx, rx) = watch::channel(None::<Credentials>);
        let session = test_session(&client, &rx);
        let desired = deep_desired();
        let now = Instant::now();
        let mut state = State::default();

        let cases = [
            (
                sync_response(
                    "other",
                    "stream",
                    VERSION,
                    Some(snapshot("epoch-1", 1, &desired)),
                    None,
                ),
                "identity_mismatch",
            ),
            (
                sync_response(
                    "gw",
                    "other",
                    VERSION,
                    Some(snapshot("epoch-1", 1, &desired)),
                    None,
                ),
                "identity_mismatch",
            ),
            (
                sync_response(
                    "gw",
                    "stream",
                    VERSION + 1,
                    Some(snapshot("epoch-1", 1, &desired)),
                    None,
                ),
                "identity_mismatch",
            ),
            (
                sync_response("gw", "stream", VERSION, None, None),
                "missing_snapshot",
            ),
            (
                sync_response(
                    "gw",
                    "stream",
                    VERSION,
                    Some(QualityConfigSnapshot {
                        desired: None,
                        ..snapshot("epoch-1", 1, &desired)
                    }),
                    None,
                ),
                "missing_desired",
            ),
            (
                sync_response(
                    "gw",
                    "stream",
                    VERSION,
                    Some(snapshot("bad/epoch", 1, &desired)),
                    None,
                ),
                "invalid_snapshot",
            ),
            (
                sync_response(
                    "gw",
                    "stream",
                    VERSION,
                    Some(QualityConfigSnapshot {
                        hash: "not-the-hash".to_owned(),
                        ..snapshot("epoch-1", 1, &desired)
                    }),
                    None,
                ),
                "invalid_snapshot",
            ),
        ];
        for (response, error) in cases {
            assert_eq!(state.accept(response, &session, now), Err(error));
        }

        let invalid = QualitySettings {
            enabled: true,
            targets: vec![QualityTarget {
                confirmed: false,
                ..target("bad", "1.1.1.1", "ipv4")
            }],
            ..Default::default()
        };
        let response = sync_response(
            "gw",
            "stream",
            VERSION,
            Some(snapshot("epoch-1", 1, &invalid)),
            None,
        );
        assert_eq!(state.accept(response, &session, now), Err("invalid_target"));

        let response = sync_response(
            "gw",
            "stream",
            VERSION,
            Some(snapshot("epoch-1", 5, &desired)),
            None,
        );
        assert_eq!(state.accept(response, &session, now), Ok(()));
        let response = sync_response(
            "gw",
            "stream",
            VERSION,
            Some(snapshot("epoch-2", 5, &desired)),
            None,
        );
        assert_eq!(state.accept(response, &session, now), Err("epoch_changed"));
        let response = sync_response(
            "gw",
            "stream",
            VERSION,
            Some(snapshot("epoch-1", 4, &desired)),
            None,
        );
        assert_eq!(
            state.accept(response, &session, now),
            Err("revision_conflict")
        );
        let mut changed = desired.clone();
        changed.upload_bps = 5;
        let response = sync_response(
            "gw",
            "stream",
            VERSION,
            Some(snapshot("epoch-1", 5, &changed)),
            None,
        );
        assert_eq!(
            state.accept(response, &session, now),
            Err("revision_conflict")
        );
    }

    #[test]
    fn rejects_invalid_grants_and_generation_rollback() {
        let client = reqwest::Client::new();
        let (_tx, rx) = watch::channel(None::<Credentials>);
        let session = test_session(&client, &rx);
        let desired = deep_desired();
        let now = Instant::now();
        let mut state = State::default();
        let response = sync_response(
            "gw",
            "stream",
            VERSION,
            Some(snapshot("epoch-1", 3, &desired)),
            Some(grant(3, 5, &["deep"])),
        );
        assert_eq!(state.accept(response, &session, now), Ok(()));

        let mut wrong_revision = grant(2, 5, &["deep"]);
        let response = sync_response(
            "gw",
            "stream",
            VERSION,
            Some(snapshot("epoch-1", 3, &desired)),
            Some(wrong_revision.clone()),
        );
        assert_eq!(state.accept(response, &session, now), Err("invalid_grant"));
        wrong_revision.revision = 3;
        wrong_revision.generation = 4;
        let response = sync_response(
            "gw",
            "stream",
            VERSION,
            Some(snapshot("epoch-1", 3, &desired)),
            Some(wrong_revision),
        );
        assert_eq!(state.accept(response, &session, now), Err("invalid_grant"));
        let mut bad_id = grant(3, 5, &["deep"]);
        bad_id.grant_id = "bad/id".to_owned();
        let response = sync_response(
            "gw",
            "stream",
            VERSION,
            Some(snapshot("epoch-1", 3, &desired)),
            Some(bad_id),
        );
        assert_eq!(state.accept(response, &session, now), Err("invalid_grant"));
        let mut long_ttl = grant(3, 5, &["deep"]);
        long_ttl.ttl_ms = 300_001;
        let response = sync_response(
            "gw",
            "stream",
            VERSION,
            Some(snapshot("epoch-1", 3, &desired)),
            Some(long_ttl),
        );
        assert_eq!(state.accept(response, &session, now), Err("invalid_grant"));

        let mut next = desired.clone();
        next.upload_bps = 10;
        let response = sync_response(
            "gw",
            "stream",
            VERSION,
            Some(snapshot("epoch-1", 4, &next)),
            Some(grant(4, 4, &["deep"])),
        );
        assert_eq!(state.accept(response, &session, now), Err("invalid_grant"));
        assert_eq!(state.snapshot.as_ref().unwrap().0.revision, 3);
        assert!(state.grant.is_some());

        let response = sync_response(
            "gw",
            "stream",
            VERSION,
            Some(snapshot("epoch-1", 3, &desired)),
            None,
        );
        assert_eq!(state.accept(response, &session, now), Ok(()));
        assert!(state.grant.is_none());
        let response = sync_response(
            "gw",
            "stream",
            VERSION,
            Some(snapshot("epoch-1", 3, &desired)),
            Some(grant(3, 4, &["deep"])),
        );
        assert_eq!(state.accept(response, &session, now), Err("invalid_grant"));
        let response = sync_response(
            "gw",
            "stream",
            VERSION,
            Some(snapshot("epoch-1", 3, &desired)),
            Some(grant(3, 5, &["deep"])),
        );
        assert_eq!(state.accept(response, &session, now), Ok(()));
    }

    #[test]
    fn apply_reports_pending_local_disabled_rejected_and_revision() {
        let local = NetworkQualityLocalConfig::default();
        let (tx, rx) = watch::channel(Applied::default());
        let state = State::default();
        let ack = state.apply(&local, &tx);
        assert_eq!(ack.status, "pending");
        assert!(ack.reasons.is_empty());
        assert_eq!(ack.revision, 0);
        assert_eq!(ack.config_epoch, "");
        assert_eq!(ack.hash, "");
        assert_eq!(ack.effective, Some(local.effective_config(None, &[])));
        assert_eq!(rx.borrow().settings, local.effective_config(None, &[]));
        assert_eq!(rx.borrow().revision, 0);
        assert!(rx.borrow().grant_id.is_empty());

        let mut state = State::default();
        state.rejection = Some("invalid_response");
        let ack = state.apply(&local, &tx);
        assert_eq!(ack.status, "rejected");
        assert_eq!(ack.reasons, vec!["invalid_response".to_owned()]);

        let client = reqwest::Client::new();
        let (_cred_tx, cred_rx) = watch::channel(None::<Credentials>);
        let session = test_session(&client, &cred_rx);
        let desired = deep_desired();
        let mut state = State::default();
        state
            .accept(
                sync_response(
                    "gw",
                    "stream",
                    VERSION,
                    Some(snapshot("epoch-1", 7, &desired)),
                    None,
                ),
                &session,
                Instant::now(),
            )
            .unwrap();
        let local_disabled = NetworkQualityLocalConfig {
            remote_config_enabled: Some(false),
            ..Default::default()
        };
        let ack = state.apply(&local_disabled, &tx);
        assert_eq!(ack.status, "local_disabled");
        assert!(ack.reasons.is_empty());
        assert_eq!(ack.config_epoch, "epoch-1");
        assert_eq!(ack.revision, 7);
        assert_eq!(ack.hash, settings_hash(&desired));
        assert_eq!(
            ack.effective,
            Some(local_disabled.effective_config(None, &[]))
        );
    }

    #[test]
    fn apply_applies_grant_and_degrades_pro_features() {
        let client = reqwest::Client::new();
        let (_tx, rx) = watch::channel(None::<Credentials>);
        let session = test_session(&client, &rx);
        let local = NetworkQualityLocalConfig::default();
        let (apply_tx, applied_rx) = watch::channel(Applied::default());

        let desired = deep_desired();
        let mut state = State::default();
        state
            .accept(
                sync_response(
                    "gw",
                    "stream",
                    VERSION,
                    Some(snapshot("epoch-1", 1, &desired)),
                    None,
                ),
                &session,
                Instant::now(),
            )
            .unwrap();
        let ack = state.apply(&local, &apply_tx);
        assert_eq!(ack.status, "partial");
        assert_eq!(ack.reasons, vec!["license_expired".to_owned()]);
        let effective = ack.effective.unwrap();
        assert!(effective.passive_enabled);
        assert!(!effective.deep_enabled);
        assert_eq!(applied_rx.borrow().revision, 1);
        assert_eq!(applied_rx.borrow().grant_id, "");
        assert!(!applied_rx.borrow().settings.deep_enabled);

        let mut state = State::default();
        state
            .accept(
                sync_response(
                    "gw",
                    "stream",
                    VERSION,
                    Some(snapshot("epoch-1", 2, &desired)),
                    Some(grant(2, 1, &["deep"])),
                ),
                &session,
                Instant::now(),
            )
            .unwrap();
        let ack = state.apply(&local, &apply_tx);
        assert_eq!(ack.status, "applied");
        assert!(ack.reasons.is_empty());
        assert_eq!(ack.effective, Some(desired));
        assert_eq!(applied_rx.borrow().revision, 2);
        assert_eq!(applied_rx.borrow().grant_id, "grant-1");
        assert!(applied_rx.borrow().settings.deep_enabled);

        let desired = pro_desired();
        let mut state = State::default();
        state
            .accept(
                sync_response(
                    "gw",
                    "stream",
                    VERSION,
                    Some(snapshot("epoch-1", 3, &desired)),
                    None,
                ),
                &session,
                Instant::now(),
            )
            .unwrap();
        let ack = state.apply(&local, &apply_tx);
        assert_eq!(ack.status, "partial");
        assert_eq!(ack.reasons, vec!["license_expired".to_owned()]);
        let effective = ack.effective.unwrap();
        assert!(!effective.deep_enabled);
        assert!(!effective.retransmission_enabled);
        assert!(!effective.congestion_enabled);

        let mut state = State::default();
        state
            .accept(
                sync_response(
                    "gw",
                    "stream",
                    VERSION,
                    Some(snapshot("epoch-1", 4, &desired)),
                    Some(grant(4, 1, &["deep"])),
                ),
                &session,
                Instant::now(),
            )
            .unwrap();
        let ack = state.apply(&local, &apply_tx);
        assert_eq!(ack.status, "partial");
        assert_eq!(ack.reasons, vec!["local_limit".to_owned()]);
        let effective = ack.effective.unwrap();
        assert!(effective.deep_enabled);
        assert!(!effective.retransmission_enabled);
        assert!(!effective.congestion_enabled);
        assert_eq!(applied_rx.borrow().revision, 4);
        assert_eq!(applied_rx.borrow().grant_id, "grant-1");

        let mut state = State::default();
        state
            .accept(
                sync_response(
                    "gw",
                    "stream",
                    VERSION,
                    Some(snapshot("epoch-1", 5, &desired)),
                    Some(grant(5, 1, &["deep", "retransmission", "congestion"])),
                ),
                &session,
                Instant::now(),
            )
            .unwrap();
        let ack = state.apply(&local, &apply_tx);
        assert_eq!(ack.status, "applied");
        assert_eq!(ack.effective, Some(desired));

        let locked = NetworkQualityLocalConfig {
            enabled: Some(false),
            ..Default::default()
        };
        let desired = QualitySettings {
            enabled: true,
            passive_enabled: true,
            upload_bps: 500,
            ..Default::default()
        };
        let mut state = State::default();
        state
            .accept(
                sync_response(
                    "gw",
                    "stream",
                    VERSION,
                    Some(snapshot("epoch-1", 6, &desired)),
                    None,
                ),
                &session,
                Instant::now(),
            )
            .unwrap();
        let ack = state.apply(&locked, &apply_tx);
        assert_eq!(ack.status, "partial");
        assert_eq!(ack.reasons, vec!["local_limit".to_owned()]);
        let effective = ack.effective.unwrap();
        assert!(!effective.enabled);
        assert!(!effective.passive_enabled);
        assert_eq!(effective.upload_bps, 500);
    }

    #[test]
    fn apply_degrades_retransmission_when_offload_is_unsafe_with_full_grant() {
        let client = reqwest::Client::new();
        let (_tx, rx) = watch::channel(None::<Credentials>);
        let session = test_session(&client, &rx);
        let local = NetworkQualityLocalConfig::default();
        let (apply_tx, applied_rx) = watch::channel(Applied::default());
        let desired = pro_desired();
        let mut state = State {
            offload_unsafe: true,
            ..State::default()
        };
        state
            .accept(
                sync_response(
                    "gw",
                    "stream",
                    VERSION,
                    Some(snapshot("epoch-1", 3, &desired)),
                    Some(grant(3, 1, &["deep", "retransmission", "congestion"])),
                ),
                &session,
                Instant::now(),
            )
            .unwrap();

        let ack = state.apply(&local, &apply_tx);

        assert_eq!(ack.status, "partial");
        assert_eq!(ack.reasons, vec!["retransmission_unavailable".to_owned()]);
        assert_eq!(ack.config_epoch, "epoch-1");
        assert_eq!(ack.revision, 3);
        assert_eq!(ack.hash, settings_hash(&desired));
        let mut expected = desired;
        expected.retransmission_enabled = false;
        assert_eq!(ack.effective, Some(expected.clone()));
        assert_eq!(applied_rx.borrow().settings, expected);
        assert_eq!(applied_rx.borrow().revision, 3);
        assert_eq!(applied_rx.borrow().grant_id, "grant-1");
    }

    #[test]
    fn apply_degrades_when_snapshot_or_grant_expires() {
        let client = reqwest::Client::new();
        let (_tx, rx) = watch::channel(None::<Credentials>);
        let session = test_session(&client, &rx);
        let local = NetworkQualityLocalConfig::default();
        let (apply_tx, applied_rx) = watch::channel(Applied::default());
        let desired = deep_desired();
        let mut state = State::default();
        let start = Instant::now()
            .checked_sub(Duration::from_millis(10))
            .unwrap();
        let mut short_grant = grant(1, 1, &["deep"]);
        short_grant.ttl_ms = 5;
        state
            .accept(
                sync_response(
                    "gw",
                    "stream",
                    VERSION,
                    Some(snapshot("epoch-1", 1, &desired)),
                    Some(short_grant),
                ),
                &session,
                start,
            )
            .unwrap();
        let ack = state.apply(&local, &apply_tx);
        assert_eq!(ack.status, "partial");
        assert_eq!(ack.reasons, vec!["license_expired".to_owned()]);
        assert!(!ack.effective.unwrap().deep_enabled);
        assert_eq!(applied_rx.borrow().revision, 1);
        assert_eq!(applied_rx.borrow().grant_id, "");

        let mut state = State::default();
        state
            .accept(
                sync_response(
                    "gw",
                    "stream",
                    VERSION,
                    Some(snapshot("epoch-1", 2, &desired)),
                    Some(grant(2, 1, &["deep"])),
                ),
                &session,
                Instant::now(),
            )
            .unwrap();
        state.snapshot.as_mut().unwrap().1 =
            Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
        let ack = state.apply(&local, &apply_tx);
        assert_eq!(ack.status, "pending");
        assert_eq!(ack.revision, 2);
        assert_eq!(ack.config_epoch, "epoch-1");
        assert_eq!(ack.hash, settings_hash(&desired));
        assert_eq!(ack.effective, Some(local.effective_config(None, &[])));
        assert_eq!(applied_rx.borrow().revision, 0);
        assert_eq!(applied_rx.borrow().grant_id, "");
        assert!(!applied_rx.borrow().settings.deep_enabled);
    }

    #[test]
    fn expiry_returns_earliest_active_deadline() {
        let now = Instant::now();
        let mut state = State::default();
        let default = state.expiry();
        assert!(default > now + Duration::from_secs(86_390));
        assert!(default <= now + Duration::from_secs(86_401));

        let snapshot_end = now + Duration::from_secs(100);
        let grant_end = now + Duration::from_secs(10);
        state.snapshot = Some((snapshot("epoch-1", 1, &basic_desired()), snapshot_end));
        state.grant = Some((grant(1, 1, &["deep"]), grant_end));
        assert_eq!(state.expiry(), grant_end);

        state.grant.as_mut().unwrap().1 = now.checked_sub(Duration::from_secs(1)).unwrap();
        assert_eq!(state.expiry(), snapshot_end);
    }
}
