use super::{
    config::NetworkQualityLocalConfig,
    config_sync, scheduler,
    transport::{Queue, Session},
};
use crate::{
    config::{AgentConfig, PlatformConfig},
    transport::{Credentials, wait_for_shutdown},
};
use netqmon_protocol::v1::{QualityObservation, QualitySettings};
use std::{
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};
use tokio::sync::watch;

#[derive(Default, PartialEq, Clone)]
pub struct Applied {
    pub settings: QualitySettings,
    pub grant_id: String,
}

pub use crate::quality_passive::set_mode;
#[must_use]
pub fn drain(applied: &Applied) -> Vec<QualityObservation> {
    crate::quality_passive::wire::observations(
        &applied.grant_id,
        applied.settings.deep_enabled,
        applied.settings.retransmission_enabled,
    )
}

struct Reset;
impl Drop for Reset {
    fn drop(&mut self) {
        set_mode(false, false, false);
        super::status::clear();
    }
}

pub(crate) fn spawn(
    config: &AgentConfig,
    boot_id: String,
    credentials: watch::Receiver<Option<Credentials>>,
    shutdown: Arc<AtomicBool>,
) -> Option<std::thread::JoinHandle<()>> {
    let local = config.network_quality.clone();
    if local.enabled == Some(false) {
        return None;
    }
    let platform = config.platform.clone();
    crate::quality_passive::set_handshake_timeout(local.handshake_timeout_seconds.unwrap_or(10));
    let url = config.controller_url.trim_end_matches('/').to_owned();
    std::thread::Builder::new()
        .name("netqmon-quality".into())
        .spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            rt.block_on(async {
                tokio::select! {
                    () = wait_for_shutdown(&shutdown) => {},
                    () = run(&local, &platform, &url, &boot_id, credentials) => {}
                }
            });
            rt.shutdown_background();
        })
        .map_err(|e| eprintln!("quality worker unavailable: {e}"))
        .ok()
}

async fn run(
    local: &NetworkQualityLocalConfig,
    platform: &PlatformConfig,
    url: &str,
    boot_id: &str,
    mut credentials: watch::Receiver<Option<Credentials>>,
) {
    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
    else {
        return;
    };
    loop {
        let Ok(auth) = credentials
            .wait_for(Option::is_some)
            .await
            .map(|v| v.clone())
        else {
            return;
        };
        let Some(auth) = auth else { continue };
        let mut id = [0; 16];
        if getrandom::fill(&mut id).is_err() {
            return;
        }
        let session = Session {
            client: &client,
            rejected: Default::default(),
            url,
            credentials: credentials.clone(),
            gateway: auth.gateway_id.clone(),
            stream: format!("{:032x}", u128::from_le_bytes(id)),
        };
        let queue = Queue::new(local.queue_max_bytes.unwrap_or(1_048_576));
        let (tx, rx) = watch::channel(Applied {
            settings: local.effective_config(None, &[]),
            ..Default::default()
        });
        let _reset = Reset;
        tokio::select! {
            biased;
            changed = credentials.wait_for(|v| v.as_ref() != Some(&auth)) => {
                if changed.is_err() { return; }
            }
            () = session.send(&queue, boot_id) => return,
            () = config_sync::run(&session, local, platform, tx) => return,
            () = scheduler::run(local, rx, &queue) => return,
        }
    }
}
pub(super) fn jitter(seconds: u64) -> Duration {
    let mut byte = [128];
    let _ = getrandom::fill(&mut byte);
    Duration::from_millis(seconds * (900 + u64::from(byte[0]) * 200 / 255))
}
pub(super) fn now() -> u64 {
    crate::telemetry::unix_ms(std::time::SystemTime::now())
}

#[cfg(test)]
mod tests {
    use super::{Applied, drain, jitter, set_mode, spawn};
    use crate::{config::AgentConfig, transport::Credentials};
    use std::sync::{Arc, atomic::AtomicBool};
    use std::time::Duration;
    use tokio::sync::watch;

    #[test]
    fn jitter_stays_within_ten_percent_bounds() {
        assert_eq!(jitter(0), Duration::ZERO);
        for _ in 0..32 {
            let delay = jitter(30);
            assert!(delay >= Duration::from_secs(27), "{delay:?}");
            assert!(delay <= Duration::from_secs(33), "{delay:?}");
            let delay = jitter(1);
            assert!(delay >= Duration::from_millis(900), "{delay:?}");
            assert!(delay <= Duration::from_millis(1100), "{delay:?}");
        }
    }

    #[test]
    fn local_handshake_timeout_defaults_to_ten_seconds() {
        let _guard = crate::quality_passive::lock_test_state();
        for (configured, expected) in [(None, 10), (Some(3), 3), (Some(30), 30), (Some(12), 12)] {
            let mut config = AgentConfig::default();
            config.network_quality.handshake_timeout_seconds = configured;
            let (_tx, rx) = watch::channel(None::<Credentials>);
            let handle = spawn(
                &config,
                "boot".to_owned(),
                rx,
                Arc::new(AtomicBool::new(true)),
            )
            .expect("quality worker");
            handle.join().unwrap();
            assert_eq!(
                crate::quality_passive::handshake_timeout_seconds(),
                expected,
                "{configured:?}"
            );
        }
    }

    #[test]
    fn passive_boundary_defaults_and_disabled_worker() {
        let applied = Applied::default();
        assert!(applied.grant_id.is_empty());
        assert!(drain(&applied).is_empty());
        set_mode(true, true, true);

        let mut config = AgentConfig::default();
        config.network_quality.enabled = Some(false);
        let (_tx, rx) = watch::channel(None::<Credentials>);
        assert!(
            spawn(
                &config,
                "boot".to_owned(),
                rx,
                Arc::new(AtomicBool::new(false))
            )
            .is_none()
        );
    }
}
