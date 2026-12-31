use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, anyhow};
use futures_util::{SinkExt as _, StreamExt as _};
use http::HeaderValue;
use http::header::AUTHORIZATION;
use netqmon_protocol::policy::{POLICY_MAX_FRAME_BYTES, PolicyCapability, PolicyWireFrame};
use tokio::sync::watch;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::{WebSocketStream, connect_async_with_config};

use crate::config::AgentConfig;
use crate::conntrack::{ConntrackContext, ProxySocketContext, SharedConntrack};
#[cfg(feature = "qos-client-priority")]
use crate::linux::qos_priority_runtime::PriorityRuntime;
use crate::topology::TopologyContext;
use crate::transport::Credentials;

use super::executor;
#[cfg(feature = "qos-client-priority")]
use super::flow_alias::AliasDirection;
use super::flow_alias::{PolicyFlowAliasCache, proxy_return_aliases, proxy_socket_return_aliases};
use super::flow_verdict::FlowVerdictWriter;
use super::shape_tags::ShapeTagRejection;
#[cfg(feature = "qos-client-priority")]
use super::shape_tags::{ShapeTagGap, priority_application_shape_tags};
use super::shaper::ShapingState;

const MIN_RETRY: Duration = Duration::from_secs(1);
const MAX_RETRY: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(20);
const RECONCILE_INTERVAL: Duration = Duration::from_secs(5);

pub(crate) struct PolicyReceiver {
    shutdown: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

fn restore_local(
    config: &AgentConfig,
    gateway_id: &str,
    boot_id: &str,
    flow_bpf_ready: bool,
    #[cfg(feature = "qos-client-priority")] priority_runtime: Option<&Arc<Mutex<PriorityRuntime>>>,
) -> Option<(String, PolicyWireFrame)> {
    #[cfg(feature = "qos-client-priority")]
    if let Some(priority_runtime) = priority_runtime {
        let restored =
            priority_runtime
                .lock()
                .ok()?
                .restore_local(gateway_id, boot_id, flow_bpf_ready)?;
        return Some((gateway_id.to_owned(), restored));
    }
    executor::restore_local(config, gateway_id, boot_id, flow_bpf_ready)
}

fn reconcile_saved(
    config: &AgentConfig,
    gateway_id: &str,
    boot_id: &str,
    flow_bpf_ready: bool,
    #[cfg(feature = "qos-client-priority")] priority_runtime: Option<&Arc<Mutex<PriorityRuntime>>>,
) -> Option<PolicyWireFrame> {
    #[cfg(feature = "qos-client-priority")]
    if let Some(priority_runtime) = priority_runtime {
        return priority_runtime
            .lock()
            .ok()?
            .reconcile_saved(gateway_id, boot_id, flow_bpf_ready);
    }
    executor::reconcile_saved_with_flow_capability(config, gateway_id, boot_id, flow_bpf_ready)
}

fn has_enabled_application_flow_policy(
    config: &AgentConfig,
    gateway_id: &str,
    #[cfg(feature = "qos-client-priority")] priority_runtime: Option<&Arc<Mutex<PriorityRuntime>>>,
) -> bool {
    #[cfg(feature = "qos-client-priority")]
    if let Some(priority_runtime) = priority_runtime {
        return priority_runtime
            .lock()
            .is_ok_and(|runtime| runtime.has_enabled_application_flow_policy());
    }

    super::state::load(&config.policy_state_path, gateway_id)
        .ok()
        .flatten()
        .is_some_and(|saved| super::snapshot_has_enabled_application_verdicts(&saved.snapshot))
}

fn health_frame_for_runtime(
    config: &AgentConfig,
    gateway_id: &str,
    boot_id: &str,
    flow_bpf_ready: bool,
    #[cfg(feature = "qos-client-priority")] priority_runtime: Option<&Arc<Mutex<PriorityRuntime>>>,
) -> PolicyWireFrame {
    let mut frame =
        executor::health_frame_with_flow_capability(config, gateway_id, boot_id, flow_bpf_ready);
    #[cfg(feature = "qos-client-priority")]
    if let Some(priority_runtime) = priority_runtime
        && let Ok(runtime) = priority_runtime.lock()
    {
        let health = runtime.health_state(gateway_id);
        if let PolicyWireFrame::PolicyHealth {
            last_applied_revision,
            controller_epoch,
            bundle_generation,
            checksum,
            capabilities,
            ..
        } = &mut frame
        {
            *last_applied_revision = health.last_applied_revision;
            *controller_epoch = health.controller_epoch;
            *bundle_generation = health.bundle_generation;
            *checksum = health.checksum;
            *capabilities =
                executor::priority_runtime_capabilities(flow_bpf_ready, health.client_block);
        }
    }
    frame
}

fn client_total_capability_for_peer(
    headers: &http::HeaderMap,
    priority_runtime_active: bool,
) -> Option<PolicyCapability> {
    headers
        .get(netqmon_protocol::policy::POLICY_CAPABILITIES_HEADER)
        .and_then(|value| value.to_str().ok())
        .filter(|value| {
            value.split(',').any(|entry| {
                entry.trim() == netqmon_protocol::policy::POLICY_CLIENT_TOTAL_CAPABILITY
            })
        })
        .map(|_| {
            if priority_runtime_active {
                PolicyCapability::Supported
            } else {
                PolicyCapability::Unsupported
            }
        })
}

fn flow_identity_tracking_enabled(flow_bpf_ready: bool, emergency_disabled: bool) -> bool {
    flow_bpf_ready && !emergency_disabled
}

fn no_app_verdicts_for_empty_alias_revoke(
    saved_snapshot_has_app_verdicts: bool,
    priority_runtime_has_app_verdicts: Option<bool>,
) -> bool {
    !priority_runtime_has_app_verdicts.unwrap_or(saved_snapshot_has_app_verdicts)
}

impl PolicyReceiver {
    pub(crate) fn spawn(
        config: AgentConfig,
        boot_id: String,
        credentials: watch::Receiver<Option<Credentials>>,
        policy_flows_enabled: Arc<AtomicBool>,
        flow_commands_enabled: Arc<AtomicBool>,
        flow_alias_cache: Arc<Mutex<PolicyFlowAliasCache>>,
        conntrack: SharedConntrack,
        topology: Arc<TopologyContext>,
        flow_verdict_writer: FlowVerdictWriter,
        flow_bpf_ready: Arc<AtomicBool>,
        shutdown: Arc<AtomicBool>,
        #[cfg(feature = "qos-client-priority")] priority_runtime: Option<
            Arc<Mutex<PriorityRuntime>>,
        >,
        #[cfg(feature = "qos-client-priority")] priority_membership_rx: Option<
            watch::Receiver<Option<Vec<(String, i32)>>>,
        >,
    ) -> Self {
        let worker_shutdown = Arc::clone(&shutdown);
        let worker = thread::Builder::new()
            .name("netqmon-policy".to_owned())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(error) => {
                        eprintln!("policy runtime could not start: {error}");
                        return;
                    }
                };
                runtime.block_on(run(
                    config,
                    boot_id,
                    credentials,
                    policy_flows_enabled,
                    flow_commands_enabled,
                    flow_alias_cache,
                    conntrack,
                    topology,
                    flow_verdict_writer,
                    flow_bpf_ready,
                    worker_shutdown,
                    #[cfg(feature = "qos-client-priority")]
                    priority_runtime,
                    #[cfg(feature = "qos-client-priority")]
                    priority_membership_rx,
                ));
                // Avoid blocking shutdown indefinitely on in-flight blocking tasks
                // such as DNS resolution started during a cancelled WebSocket connect.
                runtime.shutdown_background();
            })
            .expect("policy receiver thread must start");
        Self {
            shutdown,
            worker: Some(worker),
        }
    }

    pub(crate) fn stop(mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl Drop for PolicyReceiver {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

async fn run(
    config: AgentConfig,
    boot_id: String,
    mut credentials: watch::Receiver<Option<Credentials>>,
    policy_flows_enabled: Arc<AtomicBool>,
    flow_commands_enabled: Arc<AtomicBool>,
    flow_alias_cache: Arc<Mutex<PolicyFlowAliasCache>>,
    conntrack: SharedConntrack,
    topology: Arc<TopologyContext>,
    mut flow_verdict_writer: FlowVerdictWriter,
    flow_bpf_ready: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    #[cfg(feature = "qos-client-priority")] priority_runtime: Option<Arc<Mutex<PriorityRuntime>>>,
    #[cfg(feature = "qos-client-priority")] priority_membership_rx: Option<
        watch::Receiver<Option<Vec<(String, i32)>>>,
    >,
) {
    let stream_connected = Arc::new(AtomicBool::new(false));
    tokio::spawn(reconcile_loop(
        config.clone(),
        boot_id.clone(),
        credentials.clone(),
        Arc::clone(&flow_bpf_ready),
        Arc::clone(&stream_connected),
        Arc::clone(&shutdown),
        #[cfg(feature = "qos-client-priority")]
        priority_runtime.clone(),
        #[cfg(feature = "qos-client-priority")]
        priority_membership_rx,
    ));

    let url = match config.effective_policy_ws_url() {
        Ok(Some(url)) => url,
        Ok(None) => {
            tracing::warn!(
                "policy WebSocket is disabled: configure WSS or opt into loopback/private-network ws://"
            );
            wait_for_shutdown(&shutdown).await;
            return;
        }
        Err(error) => {
            tracing::error!(%error, "policy WebSocket URL is invalid");
            wait_for_shutdown(&shutdown).await;
            return;
        }
    };
    let mut retry_delay = MIN_RETRY;
    let mut startup_restore_checked = false;
    let mut applied_flow_snapshot = None::<(String, u64, u64, String)>;
    let emergency_disable_applied = AtomicBool::new(false);
    loop {
        if let Err(error) = synchronize_emergency_disable(
            &config,
            &flow_verdict_writer,
            &policy_flows_enabled,
            &flow_commands_enabled,
            &flow_alias_cache,
            &emergency_disable_applied,
        ) {
            tracing::warn!(%error, "could not clear application verdicts after emergency policy disable");
        }
        #[cfg(feature = "qos-client-priority")]
        if let Err(error) =
            synchronize_priority_emergency_disable(&config, priority_runtime.as_ref())
        {
            tracing::warn!(%error, "could not bypass client budgets after emergency policy disable");
        }
        if shutdown.load(Ordering::Relaxed) {
            break;
        }
        let credential = credentials.borrow().clone();
        let Some(credential) = credential else {
            tokio::select! {
                () = wait_for_shutdown(&shutdown) => break,
                _ = tokio::time::sleep(Duration::from_millis(250)) => {},
                changed = credentials.changed() => if changed.is_err() { break; },
            }
            continue;
        };
        if !startup_restore_checked {
            let restore_config = config.clone();
            let restore_gateway = credential.gateway_id.clone();
            let restore_boot_id = boot_id.clone();
            let restore_bpf_ready = flow_bpf_ready.load(Ordering::Acquire);
            #[cfg(feature = "qos-client-priority")]
            let restore_priority = priority_runtime.clone();
            let restored = tokio::task::spawn_blocking(move || {
                restore_local(
                    &restore_config,
                    &restore_gateway,
                    &restore_boot_id,
                    restore_bpf_ready,
                    #[cfg(feature = "qos-client-priority")]
                    restore_priority.as_ref(),
                )
            })
            .await
            .ok()
            .flatten();
            if let Some((gateway_id, _)) = restored {
                tracing::info!(gateway_id, "restored last persisted policy snapshot");
            }
            startup_restore_checked = true;
        }
        let session = connect_and_run(
            &url,
            &credential,
            &config,
            &boot_id,
            &mut credentials,
            &policy_flows_enabled,
            &flow_commands_enabled,
            &flow_alias_cache,
            &conntrack,
            &topology,
            &mut flow_verdict_writer,
            &flow_bpf_ready,
            &mut applied_flow_snapshot,
            &emergency_disable_applied,
            &stream_connected,
            &shutdown,
            #[cfg(feature = "qos-client-priority")]
            priority_runtime.clone(),
        )
        .await;
        stream_connected.store(false, Ordering::Release);
        match session {
            Ok(()) => retry_delay = MIN_RETRY,
            Err(error) => {
                tracing::warn!(gateway_id = credential.gateway_id, %error, "policy WebSocket disconnected");
                eprintln!("policy WebSocket disconnected: {error:#}");
                let mut sleep_remaining = jitter(retry_delay);
                retry_delay = (retry_delay * 2).min(MAX_RETRY);
                'retry_wait: loop {
                    if shutdown.load(Ordering::Relaxed) {
                        break 'retry_wait;
                    }
                    let sleep_for = sleep_remaining.min(Duration::from_secs(1));
                    tokio::select! {
                        () = wait_for_shutdown(&shutdown) => break 'retry_wait,
                        _ = tokio::time::sleep(sleep_for) => {},
                        changed = credentials.changed() => {
                            if changed.is_err() { return; }
                            break 'retry_wait;
                        },
                    }
                    if let Err(error) = synchronize_emergency_disable(
                        &config,
                        &flow_verdict_writer,
                        &policy_flows_enabled,
                        &flow_commands_enabled,
                        &flow_alias_cache,
                        &emergency_disable_applied,
                    ) {
                        tracing::warn!(%error, "could not clear application verdicts after emergency policy disable");
                    }
                    let _ = flow_verdict_writer.gc_expired(crate::linux::monotonic_ns());
                    #[cfg(feature = "qos-client-priority")]
                    if let Err(error) =
                        synchronize_priority_emergency_disable(&config, priority_runtime.as_ref())
                    {
                        tracing::warn!(%error, "could not bypass client budgets after emergency policy disable");
                    }
                    if sleep_remaining <= sleep_for {
                        break 'retry_wait;
                    }
                    sleep_remaining -= sleep_for;
                }
            }
        }
    }
}

async fn connect_and_run(
    url: &str,
    credentials: &Credentials,
    config: &AgentConfig,
    boot_id: &str,
    credentials_changed: &mut watch::Receiver<Option<Credentials>>,
    policy_flows_enabled: &AtomicBool,
    flow_commands_enabled: &AtomicBool,
    flow_alias_cache: &Mutex<PolicyFlowAliasCache>,
    conntrack: &SharedConntrack,
    topology: &TopologyContext,
    flow_verdict_writer: &mut FlowVerdictWriter,
    flow_bpf_ready: &AtomicBool,
    applied_flow_snapshot: &mut Option<(String, u64, u64, String)>,
    emergency_disable_applied: &AtomicBool,
    stream_connected: &AtomicBool,
    shutdown: &AtomicBool,
    #[cfg(feature = "qos-client-priority")] priority_runtime: Option<Arc<Mutex<PriorityRuntime>>>,
) -> Result<()> {
    #[cfg(feature = "qos-client-priority")]
    if let Some(runtime) = priority_runtime.clone() {
        let mismatch_gateway = credentials.gateway_id.clone();
        tokio::task::spawn_blocking(move || {
            runtime
                .lock()
                .map_err(|_| anyhow!("priority runtime lock poisoned"))?
                .invalidate_gateway_mismatch(&mismatch_gateway)
        })
        .await
        .context("priority gateway mismatch check task failed")?
        .context(
            "local priority policy state belongs to another gateway and could not be cleared",
        )?;
    } else {
        let mismatch_config = config.clone();
        let mismatch_gateway = credentials.gateway_id.clone();
        tokio::task::spawn_blocking(move || {
            executor::invalidate_gateway_mismatch(&mismatch_config, &mismatch_gateway)
        })
        .await
        .context("gateway mismatch check task failed")?
        .map_err(anyhow::Error::msg)
        .context(
            "local policy state belongs to another gateway and could not be safely quarantined",
        )?;
    }
    #[cfg(not(feature = "qos-client-priority"))]
    {
        let mismatch_config = config.clone();
        let mismatch_gateway = credentials.gateway_id.clone();
        tokio::task::spawn_blocking(move || {
            executor::invalidate_gateway_mismatch(&mismatch_config, &mismatch_gateway)
        })
        .await
        .context("gateway mismatch check task failed")?
        .map_err(anyhow::Error::msg)
        .context(
            "local policy state belongs to another gateway and could not be safely quarantined",
        )?;
    }
    let mut request = url
        .into_client_request()
        .context("build policy WebSocket request")?;
    let authorization = format!("Bearer {}", credentials.agent_token);
    request.headers_mut().insert(
        AUTHORIZATION,
        HeaderValue::from_str(&authorization).context("invalid enrollment credential header")?,
    );
    let mut websocket_config = WebSocketConfig::default();
    websocket_config.max_message_size = Some(POLICY_MAX_FRAME_BYTES);
    websocket_config.max_frame_size = Some(POLICY_MAX_FRAME_BYTES);
    let connect = tokio::select! {
        () = wait_for_shutdown(shutdown) => return Ok(()),
        result = tokio::time::timeout(
            CONNECT_TIMEOUT,
            connect_async_with_config(request, Some(websocket_config), false),
        ) => result,
    };
    let (mut socket, response) = connect.context("policy WebSocket connection timed out")??;
    stream_connected.store(true, Ordering::Release);
    #[cfg(feature = "qos-client-priority")]
    let priority_runtime_active = priority_runtime.is_some();
    #[cfg(not(feature = "qos-client-priority"))]
    let priority_runtime_active = false;
    let client_total_capability =
        client_total_capability_for_peer(response.headers(), priority_runtime_active);
    tracing::info!(
        policy_backend = if priority_runtime_active {
            "priority"
        } else {
            "legacy"
        },
        "policy execution backend selected"
    );
    let initial_health = {
        let health_config = config.clone();
        let health_gateway = credentials.gateway_id.clone();
        let health_boot_id = boot_id.to_owned();
        let health_bpf_ready = flow_bpf_ready.load(Ordering::Acquire);
        #[cfg(feature = "qos-client-priority")]
        let health_priority = priority_runtime.clone();
        tokio::task::spawn_blocking(move || {
            health_frame_for_runtime(
                &health_config,
                &health_gateway,
                &health_boot_id,
                health_bpf_ready,
                #[cfg(feature = "qos-client-priority")]
                health_priority.as_ref(),
            )
        })
        .await
        .context("initial policy health probe task failed")?
    };
    if !send_frame_with_shutdown(
        &mut socket,
        &initial_health,
        client_total_capability,
        shutdown,
    )
    .await?
    {
        return Ok(());
    }

    let mut heartbeat = tokio::time::interval(HEARTBEAT_INTERVAL);
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut policy_tick = tokio::time::interval_at(
        tokio::time::Instant::now() + RECONCILE_INTERVAL,
        RECONCILE_INTERVAL,
    );
    policy_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut emergency_tick = tokio::time::interval(Duration::from_secs(1));
    emergency_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_reconcile_signature = None::<String>;
    loop {
        tokio::select! {
            changed = credentials_changed.changed() => {
                if changed.is_err() && shutdown.load(Ordering::Relaxed) {
                    return Ok(());
                }
                if changed.is_err() || credentials_changed.borrow().as_ref().is_none_or(|next| next.gateway_id != credentials.gateway_id || next.agent_token != credentials.agent_token) {
                    return Err(anyhow!("enrollment credentials changed"));
                }
            }
            _ = heartbeat.tick() => {
                let frame = {
                    let health_config = config.clone();
                    let health_gateway = credentials.gateway_id.clone();
                    let health_boot_id = boot_id.to_owned();
                    let health_bpf_ready = flow_bpf_ready.load(Ordering::Acquire);
                    #[cfg(feature = "qos-client-priority")]
                    let health_priority = priority_runtime.clone();
                    tokio::task::spawn_blocking(move || {
                        health_frame_for_runtime(
                            &health_config,
                            &health_gateway,
                            &health_boot_id,
                            health_bpf_ready,
                            #[cfg(feature = "qos-client-priority")]
                            health_priority.as_ref(),
                        )
                    })
                    .await
                    .context("policy heartbeat probe task failed")?
                };
                if !send_frame_with_shutdown(
                    &mut socket,
                    &frame,
                    client_total_capability,
                    shutdown,
                )
                .await?
                {
                    return Ok(());
                }
            }
            _ = policy_tick.tick() => {
                let _ = flow_verdict_writer.gc_expired(crate::linux::monotonic_ns());
                let reconciled = {
                    let reconcile_config = config.clone();
                    let reconcile_gateway = credentials.gateway_id.clone();
                    let reconcile_boot_id = boot_id.to_owned();
                    let reconcile_bpf_ready = flow_bpf_ready.load(Ordering::Acquire);
                    #[cfg(feature = "qos-client-priority")]
                    let reconcile_priority = priority_runtime.clone();
                    tokio::task::spawn_blocking(move || {
                        reconcile_saved(
                            &reconcile_config,
                            &reconcile_gateway,
                            &reconcile_boot_id,
                            reconcile_bpf_ready,
                            #[cfg(feature = "qos-client-priority")]
                            reconcile_priority.as_ref(),
                        )
                    })
                    .await
                    .context("policy reconciliation task failed")?
                };
                if let Some(acknowledgement) = reconciled {
                    if let PolicyWireFrame::PolicyAck {
                        status,
                        capabilities,
                        controller_epoch,
                        config_revision,
                        bundle_generation,
                        checksum,
                        ..
                    } = &acknowledgement
                    {
                        let has_flow_policy = has_enabled_application_flow_policy(
                            config,
                            &credentials.gateway_id,
                            #[cfg(feature = "qos-client-priority")]
                            priority_runtime.as_ref(),
                        );
                        let flow_capability_supported = application_verdict_capable(capabilities);
                        if !std::path::Path::new(&config.policy_disabled_path).exists()
                            && emergency_disable_applied.swap(false, Ordering::AcqRel) {
                            *applied_flow_snapshot = None;
                        }
                        let accepted = matches!(status,
                            netqmon_protocol::policy::PolicyAckStatus::Applied
                                | netqmon_protocol::policy::PolicyAckStatus::Partial);
                        if accepted && flow_bpf_ready.load(Ordering::Acquire)
                            && *applied_flow_snapshot != Some((controller_epoch.clone(), *config_revision, *bundle_generation, checksum.clone())) {
                            match flow_verdict_writer.reset(*config_revision, has_flow_policy && flow_capability_supported) {
                                Ok(()) => *applied_flow_snapshot = Some((controller_epoch.clone(), *config_revision, *bundle_generation, checksum.clone())),
                                Err(error) => {
                                    flow_commands_enabled.store(false, Ordering::Release);
                                    return Err(anyhow!("could not restore BPF policy state: {error}"));
                                }
                            }
                        }
                        let flow_ready = flow_identity_tracking_enabled(
                            flow_bpf_ready.load(Ordering::Acquire),
                            std::path::Path::new(&config.policy_disabled_path).exists(),
                        );
                        policy_flows_enabled.store(flow_ready, Ordering::Release);
                        flow_commands_enabled.store(
                            has_flow_policy
                                && flow_ready
                                && flow_capability_supported
                                && matches!(
                                    status,
                                    netqmon_protocol::policy::PolicyAckStatus::Applied
                                        | netqmon_protocol::policy::PolicyAckStatus::Partial
                                ),
                            Ordering::Release,
                        );
                    }
                    if let Some(signature) = acknowledgement_signature(&acknowledgement) {
                        if last_reconcile_signature.as_ref() != Some(&signature) {
                            if !send_frame_with_shutdown(
                                &mut socket,
                                &acknowledgement,
                                client_total_capability,
                                shutdown,
                            )
                            .await?
                            {
                                return Ok(());
                            }
                            last_reconcile_signature = Some(signature);
                        }
                    }
                }
                #[cfg(feature = "qos-client-priority")]
                let metric_frames = if let Some(runtime) = priority_runtime.as_ref() {
                    executor::traffic_metrics_frames_priority(
                        &credentials.gateway_id,
                        boot_id,
                        flow_verdict_writer,
                        runtime,
                    )
                } else {
                    let bpf_drop_counters = flow_verdict_writer
                        .ready()
                        .then(|| flow_verdict_writer.policy_drop_counters());
                    let metrics_config = config.clone();
                    let metrics_gateway = credentials.gateway_id.clone();
                    let metrics_boot_id = boot_id.to_owned();
                    tokio::task::spawn_blocking(move || {
                        executor::traffic_metrics_frames_with_drop_counters(
                            &metrics_config,
                            &metrics_gateway,
                            &metrics_boot_id,
                            bpf_drop_counters,
                        )
                    })
                    .await
                    .unwrap_or_default()
                };
                #[cfg(not(feature = "qos-client-priority"))]
                let metric_frames = {
                    let bpf_drop_counters = flow_verdict_writer
                        .ready()
                        .then(|| flow_verdict_writer.policy_drop_counters());
                    let metrics_config = config.clone();
                    let metrics_gateway = credentials.gateway_id.clone();
                    let metrics_boot_id = boot_id.to_owned();
                    tokio::task::spawn_blocking(move || {
                        executor::traffic_metrics_frames_with_drop_counters(
                            &metrics_config,
                            &metrics_gateway,
                            &metrics_boot_id,
                            bpf_drop_counters,
                        )
                    })
                    .await
                    .unwrap_or_default()
                };
                for metrics in metric_frames {
                    if !send_frame_with_shutdown(
                        &mut socket,
                        &metrics,
                        client_total_capability,
                        shutdown,
                    )
                    .await?
                    {
                        return Ok(());
                    }
                }
            }
            _ = emergency_tick.tick() => {
                if let Err(error) = synchronize_emergency_disable(
                    config,
                    flow_verdict_writer,
                    policy_flows_enabled,
                    flow_commands_enabled,
                    flow_alias_cache,
                    emergency_disable_applied,
                ) {
                    tracing::warn!(%error, "could not clear application verdicts after emergency policy disable");
                }
                #[cfg(feature = "qos-client-priority")]
                if let Err(error) = synchronize_priority_emergency_disable(
                    config,
                    priority_runtime.as_ref(),
                ) {
                    tracing::warn!(%error, "could not bypass client budgets after emergency policy disable");
                }
            }
            message = socket.next() => {
                let Some(message) = message else { return Err(anyhow!("policy WebSocket closed")); };
                match message? {
                    Message::Text(text) => {
                        handle_frame(&mut socket, text.as_bytes(), credentials, config, boot_id, policy_flows_enabled, flow_commands_enabled, flow_alias_cache, conntrack, topology, flow_verdict_writer, flow_bpf_ready, applied_flow_snapshot, &mut last_reconcile_signature, emergency_disable_applied, client_total_capability, shutdown, #[cfg(feature = "qos-client-priority")] priority_runtime.as_ref()).await?;
                        if shutdown.load(Ordering::Relaxed) { return Ok(()); }
                    }
                    Message::Binary(bytes) => {
                        handle_frame(&mut socket, bytes.as_ref(), credentials, config, boot_id, policy_flows_enabled, flow_commands_enabled, flow_alias_cache, conntrack, topology, flow_verdict_writer, flow_bpf_ready, applied_flow_snapshot, &mut last_reconcile_signature, emergency_disable_applied, client_total_capability, shutdown, #[cfg(feature = "qos-client-priority")] priority_runtime.as_ref()).await?;
                        if shutdown.load(Ordering::Relaxed) { return Ok(()); }
                    }
                    Message::Ping(payload) => {
                        tokio::select! {
                            () = wait_for_shutdown(shutdown) => return Ok(()),
                            result = socket.send(Message::Pong(payload)) => {
                                result.context("reply to policy ping")?;
                            }
                        }
                    }
                    Message::Pong(_) => {},
                    Message::Close(_) => return Err(anyhow!("Collector closed the policy WebSocket")),
                    _ => return Err(anyhow!("unsupported policy WebSocket frame")),
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(100)) => {
                if shutdown.load(Ordering::Relaxed) { return Ok(()); }
            }
        }
    }
}

fn synchronize_emergency_disable(
    config: &AgentConfig,
    flow_verdict_writer: &FlowVerdictWriter,
    policy_flows_enabled: &AtomicBool,
    flow_commands_enabled: &AtomicBool,
    flow_alias_cache: &Mutex<PolicyFlowAliasCache>,
    emergency_disable_applied: &AtomicBool,
) -> Result<(), String> {
    if !std::path::Path::new(&config.policy_disabled_path).exists() {
        return Ok(());
    }

    policy_flows_enabled.store(false, Ordering::Release);
    flow_commands_enabled.store(false, Ordering::Release);
    if emergency_disable_applied.load(Ordering::Acquire) {
        return Ok(());
    }

    if flow_verdict_writer.ready() {
        flow_verdict_writer.reset(0, false)?;
    }
    if let Ok(mut aliases) = flow_alias_cache.lock() {
        aliases.clear();
    }
    emergency_disable_applied.store(true, Ordering::Release);
    tracing::info!("cleared application flow verdicts after emergency policy disable");
    Ok(())
}

#[cfg(feature = "qos-client-priority")]
fn synchronize_priority_emergency_disable(
    config: &AgentConfig,
    priority_runtime: Option<&Arc<Mutex<PriorityRuntime>>>,
) -> Result<(), String> {
    if !std::path::Path::new(&config.policy_disabled_path).exists() {
        return Ok(());
    }
    let Some(priority_runtime) = priority_runtime else {
        return Ok(());
    };
    priority_runtime
        .lock()
        .map_err(|_| "priority runtime lock poisoned".to_owned())?
        .emergency_disable()
        .map_err(|error| format!("{error:#}"))
}

fn acknowledgement_signature(frame: &PolicyWireFrame) -> Option<String> {
    let PolicyWireFrame::PolicyAck {
        gateway_id,
        controller_epoch,
        config_revision,
        bundle_generation,
        checksum,
        status,
        capabilities,
        results,
        ..
    } = frame
    else {
        return None;
    };
    serde_json::to_string(&(
        gateway_id,
        controller_epoch,
        config_revision,
        bundle_generation,
        checksum,
        status,
        capabilities,
        results,
    ))
    .ok()
}

async fn handle_frame(
    socket: &mut WebSocketStream<impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>,
    bytes: &[u8],
    credentials: &Credentials,
    config: &AgentConfig,
    boot_id: &str,
    policy_flows_enabled: &AtomicBool,
    flow_commands_enabled: &AtomicBool,
    flow_alias_cache: &Mutex<PolicyFlowAliasCache>,
    conntrack: &SharedConntrack,
    topology: &TopologyContext,
    flow_verdict_writer: &mut FlowVerdictWriter,
    flow_bpf_ready: &AtomicBool,
    applied_flow_snapshot: &mut Option<(String, u64, u64, String)>,
    last_reconcile_signature: &mut Option<String>,
    emergency_disable_applied: &AtomicBool,
    client_total_capability: Option<PolicyCapability>,
    shutdown: &AtomicBool,
    #[cfg(feature = "qos-client-priority")] priority_runtime: Option<&Arc<Mutex<PriorityRuntime>>>,
) -> Result<()> {
    if std::path::Path::new(&config.policy_disabled_path).exists() {
        synchronize_emergency_disable(
            config,
            flow_verdict_writer,
            policy_flows_enabled,
            flow_commands_enabled,
            flow_alias_cache,
            emergency_disable_applied,
        )
        .map_err(anyhow::Error::msg)
        .context("could not clear application verdicts after emergency policy disable")?;
        #[cfg(feature = "qos-client-priority")]
        if let Some(priority_runtime) = priority_runtime {
            priority_runtime
                .lock()
                .map_err(|_| anyhow!("priority runtime lock poisoned"))?
                .emergency_disable()
                .context("could not bypass client HTB assignments after emergency disable")?;
        }
    } else if emergency_disable_applied.swap(false, Ordering::AcqRel) {
        *applied_flow_snapshot = None;
    }
    if bytes.len() > POLICY_MAX_FRAME_BYTES {
        return Err(anyhow!("Collector policy frame exceeds 1 MiB"));
    }
    let frame = PolicyWireFrame::decode(bytes)
        .map_err(anyhow::Error::msg)
        .context("Collector sent an invalid policy frame")?;
    match frame {
        snapshot @ PolicyWireFrame::PolicySnapshot { .. } => {
            let flow_bpf_ready = flow_bpf_ready.load(Ordering::Acquire);
            let (frame_gateway, _, _, _, _) = snapshot
                .snapshot_identity()
                .ok_or_else(|| anyhow!("Collector frame was not a snapshot"))?;
            if frame_gateway != credentials.gateway_id {
                return Err(anyhow!(
                    "Collector snapshot gateway binding does not match enrollment"
                ));
            }
            #[cfg(feature = "qos-client-priority")]
            let mut acknowledgement = if let Some(priority_runtime) = priority_runtime {
                let mut runtime = priority_runtime
                    .lock()
                    .map_err(|_| anyhow!("priority runtime lock poisoned"))?;
                runtime.apply_snapshot(&snapshot, &credentials.gateway_id, boot_id, flow_bpf_ready)
            } else {
                let apply_config = config.clone();
                let apply_gateway = credentials.gateway_id.clone();
                let apply_boot_id = boot_id.to_owned();
                let apply_snapshot = snapshot.clone();
                tokio::task::spawn_blocking(move || {
                    executor::process_snapshot_with_flow_capability(
                        &apply_config,
                        &apply_gateway,
                        &apply_boot_id,
                        &apply_snapshot,
                        flow_bpf_ready,
                    )
                })
                .await
                .context("policy snapshot apply task failed")?
            };
            #[cfg(not(feature = "qos-client-priority"))]
            let mut acknowledgement = {
                let apply_config = config.clone();
                let apply_gateway = credentials.gateway_id.clone();
                let apply_boot_id = boot_id.to_owned();
                let apply_snapshot = snapshot.clone();
                tokio::task::spawn_blocking(move || {
                    executor::process_snapshot_with_flow_capability(
                        &apply_config,
                        &apply_gateway,
                        &apply_boot_id,
                        &apply_snapshot,
                        flow_bpf_ready,
                    )
                })
                .await
                .context("policy snapshot apply task failed")?
            };
            let needs_flow_block = matches!(
                &snapshot,
                PolicyWireFrame::PolicySnapshot { policies, .. }
                    if policies.iter().any(|policy| {
                        policy.spec.enabled
                            && (!policy.spec.selectors.applications.is_empty()
                                || !policy.spec.selectors.categories.is_empty())
                            && matches!(
                                policy.spec.action.kind,
                                netqmon_protocol::policy::PolicyActionKind::Block
                                    | netqmon_protocol::policy::PolicyActionKind::Allow
                                    | netqmon_protocol::policy::PolicyActionKind::Limit
                            )
                    })
            );
            let accepted = matches!(
                &acknowledgement,
                PolicyWireFrame::PolicyAck {
                    status: netqmon_protocol::policy::PolicyAckStatus::Applied
                        | netqmon_protocol::policy::PolicyAckStatus::Partial,
                    ..
                }
            );
            if accepted {
                let identity = snapshot
                    .snapshot_identity()
                    .expect("snapshot was validated");
                let revision = identity.2;
                let new_identity = (
                    identity.1.to_owned(),
                    revision,
                    identity.3,
                    identity.4.to_owned(),
                );
                let capability_supported = matches!(
                    &acknowledgement,
                    PolicyWireFrame::PolicyAck { capabilities, .. }
                        if application_verdict_capable(capabilities)
                );
                let enabled = needs_flow_block && capability_supported;
                let reset_result =
                    if flow_bpf_ready && *applied_flow_snapshot != Some(new_identity.clone()) {
                        flow_verdict_writer.reset(revision, enabled)
                    } else {
                        Ok(())
                    };
                if let Err(error) = &reset_result {
                    tracing::warn!(gateway_id = credentials.gateway_id, %error, "could not reset exact BPF flow verdict state");
                    mark_flow_capability_unsupported(&mut acknowledgement, &snapshot, error);
                }
                if reset_result.is_ok() && flow_bpf_ready {
                    *applied_flow_snapshot = Some(new_identity);
                    #[cfg(feature = "qos-client-priority")]
                    if let Some(priority_runtime) = priority_runtime {
                        let cleanup_result = priority_runtime
                            .lock()
                            .map_err(|_| anyhow!("priority runtime lock poisoned"))
                            .and_then(|mut runtime| {
                                runtime.prune_unused_classes_after_flow_reset()
                            });
                        if let Err(error) = cleanup_result {
                            tracing::warn!(
                                gateway_id = credentials.gateway_id,
                                revision,
                                %error,
                                "could not remove unused Agent-owned priority classes"
                            );
                            mark_priority_class_cleanup_degraded(
                                &mut acknowledgement,
                                &snapshot,
                                &format!("{error:#}"),
                            );
                        }
                    }
                } else if reset_result.is_err() {
                    *applied_flow_snapshot = None;
                }
                policy_flows_enabled.store(
                    flow_identity_tracking_enabled(
                        flow_bpf_ready,
                        std::path::Path::new(&config.policy_disabled_path).exists(),
                    ),
                    Ordering::Release,
                );
                flow_commands_enabled.store(reset_result.is_ok() && enabled, Ordering::Release);
                if !needs_flow_block && let Ok(mut aliases) = flow_alias_cache.lock() {
                    aliases.clear();
                }
            }
            if !send_frame_with_shutdown(
                socket,
                &acknowledgement,
                client_total_capability,
                shutdown,
            )
            .await?
            {
                return Ok(());
            }
            *last_reconcile_signature = acknowledgement_signature(&acknowledgement);
        }
        command @ PolicyWireFrame::FlowCommand { .. } => {
            let acknowledgement = apply_flow_command(
                command,
                &credentials.gateway_id,
                boot_id,
                config,
                flow_alias_cache,
                &conntrack,
                &topology,
                flow_commands_enabled,
                flow_verdict_writer,
                flow_bpf_ready.load(Ordering::Acquire),
                #[cfg(feature = "qos-client-priority")]
                priority_runtime,
            );
            let _ = send_frame_with_shutdown(
                socket,
                &acknowledgement,
                client_total_capability,
                shutdown,
            )
            .await?;
        }
        _ => return Err(anyhow!("Collector may only send policy_snapshot frames")),
    }
    Ok(())
}

fn apply_flow_command(
    frame: PolicyWireFrame,
    gateway_id: &str,
    boot_id: &str,
    config: &AgentConfig,
    flow_alias_cache: &Mutex<PolicyFlowAliasCache>,
    conntrack: &SharedConntrack,
    topology: &TopologyContext,
    flow_commands_enabled: &AtomicBool,
    flow_verdict_writer: &FlowVerdictWriter,
    flow_bpf_ready: bool,
    #[cfg(feature = "qos-client-priority")] priority_runtime: Option<&Arc<Mutex<PriorityRuntime>>>,
) -> PolicyWireFrame {
    use netqmon_protocol::policy::{
        FlowAckStatus, FlowCommandOperation, FlowVerdict, POLICY_WIRE_VERSION, PolicyWireFrame,
    };

    let PolicyWireFrame::FlowCommand {
        gateway_id: command_gateway,
        boot_id: command_boot,
        controller_epoch,
        config_revision,
        command_id,
        policy_flow_id,
        operation,
        verdict,
        policy_ids,
        expires_at_ms,
        issued_at_ms,
        ..
    } = frame
    else {
        unreachable!("only flow commands are rejected here")
    };
    let received_monotonic_ns = crate::linux::monotonic_ns();
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            duration.as_millis().min(i64::MAX as u128) as i64
        });
    let saved = super::state::load(&config.policy_state_path, gateway_id)
        .ok()
        .flatten();
    let (mut base_aliases, cached_client_mac) = flow_alias_cache
        .lock()
        .ok()
        .map(|cache| {
            (
                cache
                    .aliases(&policy_flow_id)
                    .map(<[_]>::to_vec)
                    .unwrap_or_default(),
                cache.client_mac(&policy_flow_id).map(str::to_owned),
            )
        })
        .unwrap_or_default();
    let mut conntrack_snapshot = conntrack
        .read()
        .map(|snapshot| Arc::clone(&snapshot))
        .unwrap_or_default();
    if operation == FlowCommandOperation::Upsert
        && base_aliases
            .iter()
            .any(|alias| conntrack_snapshot.resolve(alias).is_none())
    {
        let refreshed = Arc::new(ConntrackContext::discover());
        if let Ok(mut guard) = conntrack.write() {
            *guard = Arc::clone(&refreshed);
        }
        conntrack_snapshot = refreshed;
    }
    #[cfg(feature = "qos-client-priority")]
    let client_delivery_ifindex = cached_client_mac.as_deref().and_then(|mac| {
        priority_runtime
            .and_then(|runtime| runtime.lock().ok())
            .and_then(|runtime| runtime.client_delivery_ifindex(mac))
    });
    #[cfg(not(feature = "qos-client-priority"))]
    let client_delivery_ifindex: Option<u32> = None;
    if operation == FlowCommandOperation::Upsert
        && let Ok(mut cache) = flow_alias_cache.lock()
    {
        cache.reconcile_for_command(
            &policy_flow_id,
            client_delivery_ifindex,
            &conntrack_snapshot,
        );
        if let Some(updated) = cache.aliases(&policy_flow_id) {
            base_aliases = updated.to_vec();
        }
    }
    let mut proxy_resolution = proxy_return_aliases(&base_aliases, &conntrack_snapshot, topology);
    if !proxy_resolution.expected && proxy_resolution.aliases.is_empty() {
        // REDIRECT can terminate the connection in the local proxy without
        // exposing the translated reply tuple through conntrack. The exact
        // accepted proxy socket (client IP + client port) is independent
        // kernel evidence for the same connection.
        let sockets = ProxySocketContext::discover();
        let socket_resolution = proxy_socket_return_aliases(&base_aliases, &sockets, topology);
        if socket_resolution.expected {
            proxy_resolution = socket_resolution;
        }
    }
    if proxy_resolution.expected || !proxy_resolution.aliases.is_empty() {
        tracing::debug!(
            target: "netqmon_agent::policy::flow_trace",
            policy_flow_id,
            proxy_expected = proxy_resolution.expected,
            proxy_unresolved = proxy_resolution.unresolved,
            proxy_alias_count = proxy_resolution.aliases.len(),
            proxy_aliases = ?proxy_resolution.aliases,
            "resolved TCP REDIRECT proxy return aliases"
        );
    }
    let mut proxy_capacity_exceeded = false;
    if !proxy_resolution.aliases.is_empty()
        && let Ok(mut cache) = flow_alias_cache.lock()
    {
        for alias in &proxy_resolution.aliases {
            if cache
                .insert_proxy_return(&policy_flow_id, alias.clone())
                .is_err()
            {
                proxy_capacity_exceeded = true;
            }
        }
    }
    let (aliases, observed_aliases, client_mac, flow_ended, flow_partial) = flow_alias_cache
        .lock()
        .map_or((Vec::new(), Vec::new(), None, false, false), |cache| {
            (
                cache
                    .aliases(&policy_flow_id)
                    .map(<[_]>::to_vec)
                    .unwrap_or_default(),
                cache.observed_aliases(&policy_flow_id),
                cache.client_mac(&policy_flow_id).map(str::to_owned),
                cache.is_ended(&policy_flow_id),
                cache.is_partial(&policy_flow_id),
            )
        });
    let proxy_unresolved = proxy_resolution.expected
        && (proxy_resolution.aliases.is_empty() || proxy_resolution.unresolved);
    let endpoint_aliases = flow_alias_cache
        .lock()
        .map(|cache| cache.endpoint_block_aliases(&policy_flow_id))
        .unwrap_or_default();
    let alias_count = u32::try_from(aliases.len()).unwrap_or(u32::MAX);
    let hooks = aliases.iter().map(|alias| alias.hook).collect::<Vec<_>>();
    let ifindices = aliases
        .iter()
        .map(|alias| alias.ifindex)
        .collect::<Vec<_>>();
    let protocol = aliases.first().map(|key| key.protocol);
    let stale_command = flow_alias_cache.lock().map_or(true, |cache| {
        cache.command_is_stale(&policy_flow_id, issued_at_ms)
    });
    let revision_matches = {
        #[cfg(feature = "qos-client-priority")]
        if let Some(priority_runtime) = priority_runtime {
            priority_runtime.lock().is_ok_and(|runtime| {
                runtime.flow_revision_matches(&controller_epoch, config_revision)
            })
        } else {
            saved.as_ref().is_some_and(|state| {
                state.controller_epoch == controller_epoch
                    && state.config_revision == config_revision
            })
        }
        #[cfg(not(feature = "qos-client-priority"))]
        saved.as_ref().is_some_and(|state| {
            state.controller_epoch == controller_epoch && state.config_revision == config_revision
        })
    };
    let policy_references_valid = {
        #[cfg(feature = "qos-client-priority")]
        if let Some(priority_runtime) = priority_runtime {
            let application_verdict = verdict.filter(|verdict| {
                matches!(
                    verdict,
                    FlowVerdict::Shape | FlowVerdict::Block | FlowVerdict::Allow
                )
            });
            application_verdict.is_some()
                && client_mac.as_deref().is_some_and(|client_mac| {
                    priority_runtime.lock().is_ok_and(|runtime| {
                        runtime.application_policy_references_valid(
                            &controller_epoch,
                            config_revision,
                            &policy_ids,
                            client_mac,
                            application_verdict.expect("application verdict checked above"),
                            issued_at_ms,
                            expires_at_ms,
                        )
                    })
                })
        } else {
            flow_command_policy_references_valid(
                saved.as_ref(),
                &policy_ids,
                verdict,
                issued_at_ms,
                expires_at_ms,
            )
        }
        #[cfg(not(feature = "qos-client-priority"))]
        flow_command_policy_references_valid(
            saved.as_ref(),
            &policy_ids,
            verdict,
            issued_at_ms,
            expires_at_ms,
        )
    };
    let (mut status, mut reason_code) = if command_gateway != gateway_id || command_boot != boot_id
    {
        (
            FlowAckStatus::Failed,
            Some("flow_identity_unresolved".to_owned()),
        )
    } else if expires_at_ms <= now_ms {
        (FlowAckStatus::Expired, Some("expired".to_owned()))
    } else if std::path::Path::new(&config.policy_disabled_path).exists() {
        (
            FlowAckStatus::Unsupported,
            Some("emergency_disabled".to_owned()),
        )
    } else if !revision_matches {
        (
            FlowAckStatus::Unsupported,
            Some("revision_mismatch".to_owned()),
        )
    } else if operation == FlowCommandOperation::Upsert
        && !flow_commands_enabled.load(Ordering::Acquire)
    {
        (
            FlowAckStatus::Unsupported,
            Some("application_policy_disabled".to_owned()),
        )
    } else if operation == FlowCommandOperation::Upsert && !flow_bpf_ready {
        (
            FlowAckStatus::Unsupported,
            Some("application_enforcement_unavailable".to_owned()),
        )
    } else if operation == FlowCommandOperation::Upsert && flow_ended {
        (
            FlowAckStatus::Unsupported,
            Some("flow_identity_unresolved".to_owned()),
        )
    } else if stale_command && alias_count != 0 {
        (
            FlowAckStatus::Expired,
            Some("stale_flow_command".to_owned()),
        )
    } else if alias_count == 0 {
        let saved_snapshot_has_app_verdicts = saved
            .as_ref()
            .is_some_and(|state| super::snapshot_has_enabled_application_verdicts(&state.snapshot));
        #[cfg(feature = "qos-client-priority")]
        let priority_runtime_has_app_verdicts = priority_runtime.map(|runtime| {
            runtime.lock().map_or(true, |runtime| {
                runtime.has_enabled_application_flow_policy()
            })
        });
        #[cfg(not(feature = "qos-client-priority"))]
        let priority_runtime_has_app_verdicts = None;
        let no_app_verdicts = no_app_verdicts_for_empty_alias_revoke(
            saved_snapshot_has_app_verdicts,
            priority_runtime_has_app_verdicts,
        );
        if operation == FlowCommandOperation::Revoke && no_app_verdicts {
            (FlowAckStatus::Applied, None)
        } else {
            (
                FlowAckStatus::Unsupported,
                Some("flow_identity_unresolved".to_owned()),
            )
        }
    } else if let Some(protocol) = protocol {
        let ttl_ms = expires_at_ms.saturating_sub(issued_at_ms);
        if (protocol == 17 && ttl_ms > 30_000)
            || (protocol == 6 && ttl_ms > 120_000)
            || !matches!(protocol, 6 | 17)
            || aliases.iter().any(|key| key.protocol != protocol)
        {
            (FlowAckStatus::Failed, Some("invalid_flow_ttl".to_owned()))
        } else if operation == FlowCommandOperation::Upsert && !policy_references_valid {
            (
                FlowAckStatus::Failed,
                Some("invalid_policy_reference".to_owned()),
            )
        } else {
            match (operation, verdict) {
                (FlowCommandOperation::Upsert, Some(FlowVerdict::Block)) => {
                    let remaining_ms = expires_at_ms.saturating_sub(now_ms).max(0) as u64;
                    let deadline = received_monotonic_ns
                        .saturating_add(remaining_ms.saturating_mul(1_000_000));
                    if let (Some(policy_id), Some(client_mac)) =
                        (policy_ids.first(), client_mac.as_deref())
                    {
                        let endpoint_expiry = if config.policy_application_endpoint_cache_enabled {
                            #[cfg(feature = "qos-client-priority")]
                            if let Some(runtime) = priority_runtime {
                                runtime.lock().ok().and_then(|runtime| {
                                    runtime.endpoint_block_expiry(
                                        &policy_ids,
                                        client_mac,
                                        issued_at_ms,
                                        now_ms,
                                    )
                                })
                            } else {
                                saved.as_ref().and_then(|state| {
                                    super::endpoint_block::expires_at_ms(
                                        &state.snapshot,
                                        &policy_ids,
                                        client_mac,
                                        issued_at_ms,
                                        now_ms,
                                    )
                                })
                            }
                            #[cfg(not(feature = "qos-client-priority"))]
                            saved.as_ref().and_then(|state| {
                                super::endpoint_block::expires_at_ms(
                                    &state.snapshot,
                                    &policy_ids,
                                    client_mac,
                                    issued_at_ms,
                                    now_ms,
                                )
                            })
                        } else {
                            None
                        };
                        let block_aliases = block_aliases_for_both_directions_and_hooks(&aliases);
                        match flow_verdict_writer
                            .install_block(
                                &block_aliases,
                                &observed_aliases,
                                &command_id,
                                &policy_flow_id,
                                policy_id,
                                client_mac,
                                config_revision,
                                deadline,
                            )
                            .and_then(|count| {
                                if let Some(expiry) = endpoint_expiry {
                                    let remaining_ms = expiry.saturating_sub(now_ms) as u64;
                                    let endpoint_deadline = received_monotonic_ns
                                        .saturating_add(remaining_ms.saturating_mul(1_000_000));
                                    flow_verdict_writer.remember_endpoint_blocks(
                                        &endpoint_aliases,
                                        &policy_flow_id,
                                        policy_id,
                                        client_mac,
                                        config_revision,
                                        endpoint_deadline,
                                    )?;
                                }
                                Ok(count)
                            }) {
                            Ok(_) => {
                                if let Ok(mut cache) = flow_alias_cache.lock() {
                                    cache.record_command(&policy_flow_id, issued_at_ms);
                                }
                                block_ack_status(
                                    proxy_capacity_exceeded,
                                    proxy_unresolved,
                                    flow_partial,
                                )
                            }
                            Err(error) => (
                                FlowAckStatus::Failed,
                                Some(
                                    if error.starts_with("block_owner_capacity_exceeded:") {
                                        "block_owner_capacity_exceeded"
                                    } else {
                                        "bpf_map_write_failed"
                                    }
                                    .to_owned(),
                                ),
                            ),
                        }
                    } else {
                        (
                            FlowAckStatus::Failed,
                            Some("flow_identity_unresolved".to_owned()),
                        )
                    }
                }
                (FlowCommandOperation::Upsert, Some(FlowVerdict::Allow)) => {
                    let installed_aliases = block_aliases_for_both_directions_and_hooks(&aliases);
                    match flow_verdict_writer
                        .clear_aliases(&installed_aliases, Some(&policy_flow_id), &command_id)
                        .and_then(|count| {
                            if let Some(client_mac) = client_mac.as_deref() {
                                flow_verdict_writer
                                    .forget_endpoint_blocks(&endpoint_aliases, client_mac)?;
                            }
                            Ok(count)
                        }) {
                        Ok(_) => {
                            if let Ok(mut cache) = flow_alias_cache.lock() {
                                cache.record_command(&policy_flow_id, issued_at_ms);
                            }
                            (FlowAckStatus::Applied, None)
                        }
                        Err(_) => (
                            FlowAckStatus::Failed,
                            Some("bpf_map_write_failed".to_owned()),
                        ),
                    }
                }
                (FlowCommandOperation::Upsert, Some(FlowVerdict::Shape)) => {
                    let direction = |alias: &crate::flow::FlowKey| {
                        flow_alias_cache
                            .lock()
                            .ok()
                            .and_then(|cache| cache.direction(&policy_flow_id, alias))
                    };
                    #[cfg(feature = "qos-client-priority")]
                    let shape_direction = |alias: &crate::flow::FlowKey| {
                        flow_alias_cache
                            .lock()
                            .ok()
                            .and_then(|cache| cache.shape_direction(&policy_flow_id, alias))
                    };
                    #[allow(unused_mut)]
                    let mut unresolved_direction = false;
                    #[allow(unused_mut)]
                    let mut unresolved_class = false;
                    #[allow(unused_mut)]
                    let mut tuple_unverified = flow_alias_cache
                        .lock()
                        .ok()
                        .is_some_and(|cache| cache.has_unverified_aliases(&policy_flow_id));
                    let tags: Option<Vec<(crate::flow::FlowKey, u32)>> = {
                        #[cfg(feature = "qos-client-priority")]
                        if let Some(priority_runtime) = priority_runtime {
                            let selection = client_mac.as_deref().and_then(|client_mac| {
                                priority_runtime.lock().ok().map(|runtime| {
                                    priority_application_shape_tags(
                                        &runtime,
                                        &aliases,
                                        client_mac,
                                        &policy_ids,
                                        &shape_direction,
                                    )
                                })
                            });
                            match selection {
                                Some(selection) => {
                                    unresolved_direction = selection
                                        .unresolved
                                        .contains(&ShapeTagGap::DirectionUnknown);
                                    unresolved_class = selection
                                        .unresolved
                                        .contains(&ShapeTagGap::ClassUnresolved);
                                    Some(selection.tags)
                                }
                                None => None,
                            }
                        } else {
                            saved.as_ref().and_then(|state| {
                                application_shape_tags(
                                    state.shaping_state.as_ref()?,
                                    &aliases,
                                    client_mac.as_deref()?,
                                    &policy_ids,
                                    &direction,
                                    &shared_wan_ingress_ifindices(state),
                                )
                            })
                        }
                        #[cfg(not(feature = "qos-client-priority"))]
                        saved.as_ref().and_then(|state| {
                            application_shape_tags(
                                state.shaping_state.as_ref()?,
                                &aliases,
                                client_mac.as_deref()?,
                                &policy_ids,
                                &direction,
                                &shared_wan_ingress_ifindices(state),
                            )
                        })
                    };
                    match tags {
                        Some(tags) if !tags.is_empty() => {
                            #[cfg(feature = "qos-client-priority")]
                            let legacy_shaping = priority_runtime.is_none();
                            #[cfg(not(feature = "qos-client-priority"))]
                            let legacy_shaping = true;
                            if legacy_shaping
                                && let Some(state) = saved.as_ref()
                                && !shared_wan_ingress_ifindices(state).is_empty()
                                && state
                                    .shaping_state
                                    .as_ref()
                                    .and_then(|shape| shape.upload_interface.as_ref())
                                    .is_some_and(|upload| {
                                        upload.application_classes.iter().any(|class| {
                                            client_mac.as_deref().is_some_and(|mac| {
                                                class.mac.eq_ignore_ascii_case(mac)
                                            }) && policy_ids.contains(&class.policy_id)
                                        })
                                    })
                                && !tags.iter().any(|(alias, _)| alias.hook == 1)
                            {
                                unresolved_class = true;
                            }
                            if legacy_shaping
                                && proxy_resolution.expected
                                && saved.as_ref().is_some_and(|state| {
                                    !shared_wan_ingress_ifindices(state).is_empty()
                                })
                            {
                                // A REDIRECT/TPROXY can terminate the client
                                // packet locally before the common WAN queue.
                                unresolved_class = true;
                            }
                            let remaining_ms = expires_at_ms.saturating_sub(now_ms).max(0) as u64;
                            let deadline = crate::linux::monotonic_ns()
                                .saturating_add(remaining_ms.saturating_mul(1_000_000));
                            match flow_verdict_writer.install_shape(
                                &tags,
                                &command_id,
                                &policy_flow_id,
                                config_revision,
                                deadline,
                            ) {
                                Ok(_) => {
                                    if let Ok(mut cache) = flow_alias_cache.lock() {
                                        cache.record_command(&policy_flow_id, issued_at_ms);
                                        #[cfg(feature = "qos-client-priority")]
                                        if priority_runtime.is_some() {
                                            cache.remember_shape(
                                                &policy_flow_id,
                                                &controller_epoch,
                                                config_revision,
                                                &policy_ids,
                                                &tags,
                                                deadline,
                                            );
                                            if tuple_unverified
                                                && let Some(mac) = client_mac.as_deref()
                                            {
                                                let now = crate::linux::monotonic_ns();
                                                if let Some(pending) =
                                                    cache.unresolved_aliases(&policy_flow_id)
                                                {
                                                    tuple_unverified = pending.is_empty()
                                                        || !pending.iter().all(|alias| {
                                                            flow_verdict_writer
                                                                .active_shape_owner(
                                                                    alias,
                                                                    config_revision,
                                                                    now,
                                                                )
                                                                .is_some_and(|(peer, tag)| {
                                                                    cache.peer_shape_covers(
                                                                        &policy_flow_id,
                                                                        &peer,
                                                                        alias,
                                                                        tag,
                                                                        mac,
                                                                        &controller_epoch,
                                                                        config_revision,
                                                                        &policy_ids,
                                                                        now,
                                                                    )
                                                                })
                                                        });
                                                }
                                            }
                                        }
                                    }
                                    if config.log_level >= crate::config::LogLevel::Debug
                                        && (unresolved_direction
                                            || unresolved_class
                                            || tuple_unverified
                                            || flow_partial)
                                    {
                                        eprintln!(
                                            "application shape coverage incomplete: flow={policy_flow_id} unresolved_direction={unresolved_direction} unresolved_class={unresolved_class} tuple_unverified={tuple_unverified} flow_partial={flow_partial}"
                                        );
                                    }
                                    shape_coverage_status(
                                        unresolved_direction
                                            || unresolved_class
                                            || tuple_unverified
                                            || flow_partial,
                                    )
                                }
                                Err(_) => (
                                    FlowAckStatus::Failed,
                                    Some("bpf_map_write_failed".to_owned()),
                                ),
                            }
                        }
                        _ => {
                            let controlled_hook = {
                                #[cfg(feature = "qos-client-priority")]
                                if let Some(priority_runtime) = priority_runtime {
                                    priority_runtime.lock().is_ok_and(|runtime| {
                                        aliases.iter().any(|alias| {
                                            runtime.controls_flow_hook(alias.hook, alias.ifindex)
                                        })
                                    })
                                } else {
                                    aliases
                                        .iter()
                                        .any(|alias| alias.ifindex != 0 && alias.hook == 2)
                                }
                                #[cfg(not(feature = "qos-client-priority"))]
                                aliases
                                    .iter()
                                    .any(|alias| alias.ifindex != 0 && alias.hook == 2)
                            };
                            let flow_direction_known = {
                                #[cfg(feature = "qos-client-priority")]
                                {
                                    aliases.iter().any(|alias| {
                                        shape_direction(alias).is_some_and(|direction| {
                                            direction != AliasDirection::Unshaped
                                        })
                                    })
                                }
                                #[cfg(not(feature = "qos-client-priority"))]
                                {
                                    aliases.iter().any(|alias| direction(alias).is_some())
                                }
                            };
                            (
                                FlowAckStatus::Unsupported,
                                Some(
                                    ShapeTagRejection {
                                        controlled_hook,
                                        client_mac_present: client_mac.is_some(),
                                        flow_direction_known,
                                        direction_unknown: unresolved_direction,
                                        tuple_unverified,
                                    }
                                    .reason()
                                    .to_owned(),
                                ),
                            )
                        }
                    }
                }
                (FlowCommandOperation::Revoke, None) => {
                    let installed_aliases = block_aliases_for_both_directions_and_hooks(&aliases);
                    match flow_verdict_writer
                        .clear_aliases(&installed_aliases, Some(&policy_flow_id), &command_id)
                        .and_then(|count| {
                            if let Some(client_mac) = client_mac.as_deref() {
                                flow_verdict_writer.forget_endpoint_blocks_for_revoke(
                                    &endpoint_aliases,
                                    client_mac,
                                    &policy_flow_id,
                                )?;
                            }
                            Ok(count)
                        }) {
                        Ok(_) => {
                            if let Ok(mut cache) = flow_alias_cache.lock() {
                                cache.record_command(&policy_flow_id, issued_at_ms);
                            }
                            (FlowAckStatus::Applied, None)
                        }
                        Err(_) => (
                            FlowAckStatus::Failed,
                            Some("bpf_map_write_failed".to_owned()),
                        ),
                    }
                }
                _ => (
                    FlowAckStatus::Failed,
                    Some("invalid_flow_operation".to_owned()),
                ),
            }
        }
    } else {
        (
            FlowAckStatus::Unsupported,
            Some("flow_identity_unresolved".to_owned()),
        )
    };
    if flow_partial && status == FlowAckStatus::Applied {
        status = FlowAckStatus::Partial;
        reason_code = Some("partial_alias_coverage".to_owned());
    }
    let reported_at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(now_ms, |duration| {
            duration.as_millis().min(i64::MAX as u128) as i64
        });
    let failure_class = match reason_code.as_deref() {
        Some("expired" | "stale_flow_command") => "classification_or_command_late",
        Some(
            "flow_identity_unresolved"
            | "flow_identity_partial"
            | "flow_identity_or_alias_mismatch",
        ) => "flow_identity_or_alias_mismatch",
        Some("bpf_map_write_failed") => "bpf_map_write_failure",
        Some("traffic_not_on_controlled_hook") => "traffic_not_on_controlled_hook",
        Some(_) => "flow_command_rejected",
        None => "none",
    };
    let command_processing_ms = reported_at_ms.saturating_sub(now_ms);
    let command_age_ms = reported_at_ms.saturating_sub(issued_at_ms);
    if matches!(status, FlowAckStatus::Applied | FlowAckStatus::Partial) {
        tracing::debug!(
            target: "netqmon_agent::policy::flow_trace",
            command_id,
            policy_flow_id,
            config_revision,
            ?operation,
            ?verdict,
            policy_ids = ?policy_ids,
            alias_count,
            hooks = ?hooks,
            ifindices = ?ifindices,
            client_identity_present = client_mac.is_some(),
            command_issued_at_ms = issued_at_ms,
            command_received_at_ms = now_ms,
            command_reported_at_ms = reported_at_ms,
            command_age_ms,
            command_processing_ms,
            ?status,
            "FlowCommand execution completed"
        );
    } else {
        tracing::warn!(
            target: "netqmon_agent::policy::flow_trace",
            command_id,
            policy_flow_id,
            config_revision,
            ?operation,
            ?verdict,
            policy_ids = ?policy_ids,
            alias_count,
            hooks = ?hooks,
            ifindices = ?ifindices,
            client_identity_present = client_mac.is_some(),
            command_issued_at_ms = issued_at_ms,
            command_received_at_ms = now_ms,
            command_reported_at_ms = reported_at_ms,
            command_age_ms,
            command_processing_ms,
            failure_class,
            reason_code = reason_code.as_deref().unwrap_or(""),
            ?status,
            "FlowCommand execution rejected"
        );
    }
    PolicyWireFrame::FlowAck {
        wire_version: POLICY_WIRE_VERSION,
        gateway_id: gateway_id.to_owned(),
        boot_id: boot_id.to_owned(),
        controller_epoch,
        command_id,
        policy_flow_id,
        config_revision,
        status,
        reason_code,
        alias_count,
        reported_at_ms,
    }
}

fn block_ack_status(
    proxy_capacity_exceeded: bool,
    proxy_unresolved: bool,
    flow_partial: bool,
) -> (netqmon_protocol::policy::FlowAckStatus, Option<String>) {
    use netqmon_protocol::policy::FlowAckStatus;
    if proxy_capacity_exceeded {
        (
            FlowAckStatus::Partial,
            Some("proxy_alias_capacity_exceeded".to_owned()),
        )
    } else if proxy_unresolved {
        (
            FlowAckStatus::Partial,
            Some("proxy_return_path_unresolved".to_owned()),
        )
    } else if flow_partial {
        (
            FlowAckStatus::Partial,
            Some("partial_alias_coverage".to_owned()),
        )
    } else {
        (FlowAckStatus::Applied, None)
    }
}

fn block_aliases_for_both_directions_and_hooks(
    aliases: &[crate::flow::FlowKey],
) -> Vec<crate::flow::FlowKey> {
    const MAX_BLOCK_ALIASES: usize = 8;
    let mut result = Vec::with_capacity(MAX_BLOCK_ALIASES);
    let mut push = |alias: crate::flow::FlowKey| {
        if result.len() < MAX_BLOCK_ALIASES && !result.contains(&alias) {
            result.push(alias);
        }
    };
    for alias in aliases.iter().take(MAX_BLOCK_ALIASES) {
        push(alias.clone());
    }
    for alias in aliases.iter().take(MAX_BLOCK_ALIASES) {
        let mut reverse = alias.clone();
        std::mem::swap(
            &mut reverse.source_address,
            &mut reverse.destination_address,
        );
        std::mem::swap(&mut reverse.source_port, &mut reverse.destination_port);
        let mut reverse_ingress = reverse.clone();
        reverse_ingress.hook = 1;
        push(reverse_ingress);
        let mut reverse_egress = reverse;
        reverse_egress.hook = 2;
        push(reverse_egress);
        let mut other_hook = alias.clone();
        other_hook.hook = if alias.hook == 1 { 2 } else { 1 };
        push(other_hook);
    }
    result
}

fn application_verdict_capable(
    capabilities: &netqmon_protocol::policy::PolicyCapabilities,
) -> bool {
    use netqmon_protocol::policy::PolicyCapability;
    capabilities.application_block != PolicyCapability::Unsupported
        || capabilities.application_limit == PolicyCapability::Supported
}

fn shape_coverage_status(
    incomplete: bool,
) -> (netqmon_protocol::policy::FlowAckStatus, Option<String>) {
    use netqmon_protocol::policy::FlowAckStatus;

    if incomplete {
        (
            FlowAckStatus::Partial,
            Some("partial_alias_coverage".to_owned()),
        )
    } else {
        (FlowAckStatus::Applied, None)
    }
}

fn application_shape_tags(
    shaping: &ShapingState,
    aliases: &[crate::flow::FlowKey],
    client_mac: &str,
    policy_ids: &[String],
    direction: &impl Fn(&crate::flow::FlowKey) -> Option<super::shaper::Direction>,
    shared_wan_ingress: &[u32],
) -> Option<Vec<(crate::flow::FlowKey, u32)>> {
    let mut tags = Vec::new();
    for alias in aliases.iter().filter(|alias| {
        alias.hook == 2 || (alias.hook == 1 && shared_wan_ingress.contains(&alias.ifindex))
    }) {
        let class = policy_ids.iter().find_map(|policy_id| {
            shaping
                .interfaces()
                .filter(|interface| {
                    if alias.hook == 1 {
                        shaping
                            .upload_interface
                            .as_ref()
                            .is_some_and(|upload| upload.ifindex == interface.ifindex)
                            && direction(alias) == Some(super::shaper::Direction::Upload)
                    } else {
                        interface.ifindex == alias.ifindex
                    }
                })
                .find_map(|interface| {
                    interface.application_classes.iter().find(|class| {
                        class.policy_id == *policy_id
                            && class.mac.eq_ignore_ascii_case(client_mac)
                            && class.ifindex == interface.ifindex
                            && (!interface.shared_egress
                                || direction(alias) == Some(class.direction))
                    })
                })
        });
        if let Some(class) = class {
            tags.push((alias.clone(), u32::from(class.tag)));
        }
    }
    (!tags.is_empty()).then_some(tags)
}

fn shared_wan_ingress_ifindices(state: &super::state::PolicyState) -> Vec<u32> {
    let Some(upload) = state
        .shaping_state
        .as_ref()
        .and_then(|shape| shape.upload_interface.as_ref())
    else {
        return Vec::new();
    };
    if !state.shaping_marks.iter().any(|rule| {
        rule.direction == super::shaper::Direction::Upload && rule.interface_out != upload.name
    }) {
        return Vec::new();
    }
    state
        .shaping_marks
        .iter()
        .filter(|rule| rule.direction == super::shaper::Direction::Upload)
        .filter_map(|rule| nix::net::if_::if_nametoindex(rule.interface_in.as_str()).ok())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn mark_flow_capability_unsupported(
    acknowledgement: &mut PolicyWireFrame,
    snapshot: &PolicyWireFrame,
    error: &str,
) {
    use netqmon_protocol::policy::{
        PolicyAckStatus, PolicyCapability, PolicyResultStatus, PolicyWireFrame,
    };

    let PolicyWireFrame::PolicyAck {
        status,
        capabilities,
        results,
        ..
    } = acknowledgement
    else {
        return;
    };
    capabilities.application_block = PolicyCapability::Unsupported;
    capabilities.application_limit = PolicyCapability::Unsupported;
    if *status == PolicyAckStatus::Applied {
        *status = PolicyAckStatus::Partial;
    }
    let app_policy_ids = match snapshot {
        PolicyWireFrame::PolicySnapshot { policies, .. } => policies
            .iter()
            .filter(|policy| {
                policy.spec.enabled
                    && (!policy.spec.selectors.applications.is_empty()
                        || !policy.spec.selectors.categories.is_empty())
                    && matches!(
                        policy.spec.action.kind,
                        netqmon_protocol::policy::PolicyActionKind::Block
                            | netqmon_protocol::policy::PolicyActionKind::Allow
                            | netqmon_protocol::policy::PolicyActionKind::Limit
                    )
            })
            .map(|policy| policy.id.as_str())
            .collect::<std::collections::HashSet<_>>(),
        _ => return,
    };
    for result in results
        .iter_mut()
        .filter(|result| app_policy_ids.contains(result.policy_id.as_str()))
    {
        result.status = PolicyResultStatus::Unsupported;
        result.reason_code = Some("unsupported_bpf_verifier".to_owned());
        result.message = Some(format!("exact BPF flow verdict setup failed: {error}"));
    }
}

#[cfg(feature = "qos-client-priority")]
fn mark_priority_class_cleanup_degraded(
    acknowledgement: &mut PolicyWireFrame,
    snapshot: &PolicyWireFrame,
    error: &str,
) {
    use netqmon_protocol::policy::{
        PolicyAckStatus, PolicyActionKind, PolicyResultStatus, PolicyWireFrame,
    };

    let PolicyWireFrame::PolicyAck {
        status, results, ..
    } = acknowledgement
    else {
        return;
    };
    let app_limit_policy_ids = match snapshot {
        PolicyWireFrame::PolicySnapshot { policies, .. } => policies
            .iter()
            .filter(|policy| {
                policy.spec.action.kind == PolicyActionKind::Limit
                    && (!policy.spec.selectors.applications.is_empty()
                        || !policy.spec.selectors.categories.is_empty())
            })
            .map(|policy| policy.id.as_str())
            .collect::<std::collections::HashSet<_>>(),
        _ => return,
    };
    if *status == PolicyAckStatus::Applied {
        *status = PolicyAckStatus::Partial;
    }
    for result in results
        .iter_mut()
        .filter(|result| app_limit_policy_ids.contains(result.policy_id.as_str()))
    {
        if matches!(
            result.status,
            PolicyResultStatus::Applied | PolicyResultStatus::Disabled
        ) {
            result.status = PolicyResultStatus::Degraded;
            result.reason_code = Some("priority_class_cleanup_failed".to_owned());
            result.message = Some(format!(
                "FlowVerdict state was reset, but an unused Agent-owned HTB class could not be removed: {error}"
            ));
        }
    }
}

fn flow_command_policy_references_valid(
    state: Option<&super::state::PolicyState>,
    policy_ids: &[String],
    verdict: Option<netqmon_protocol::policy::FlowVerdict>,
    issued_at_ms: i64,
    expires_at_ms: i64,
) -> bool {
    use netqmon_protocol::policy::{FlowVerdict, PolicyActionKind, PolicyWireFrame};

    let Some(state) = state else {
        return false;
    };
    let PolicyWireFrame::PolicySnapshot {
        policies,
        schedule_intervals,
        valid_until_ms,
        ..
    } = &state.snapshot
    else {
        return false;
    };
    if policy_ids.is_empty() || issued_at_ms >= expires_at_ms || expires_at_ms > *valid_until_ms {
        return false;
    }
    policy_ids.iter().all(|policy_id| {
        let Some(policy) = policies.iter().find(|policy| policy.id == *policy_id) else {
            return false;
        };
        let active_schedule = if policy.spec.schedule.is_some() {
            schedule_intervals
                .iter()
                .find(|intervals| intervals.policy_id == *policy_id)
                .and_then(|intervals| {
                    intervals.intervals.iter().find(|interval| {
                        interval.start_ms <= issued_at_ms && issued_at_ms < interval.end_ms
                    })
                })
                .is_some_and(|interval| expires_at_ms <= interval.end_ms)
        } else {
            true
        };
        active_schedule
            && policy.spec.enabled
            && (!policy.spec.selectors.applications.is_empty()
                || !policy.spec.selectors.categories.is_empty())
            && (match verdict {
                Some(FlowVerdict::Block) => policy.spec.action.kind == PolicyActionKind::Block,
                Some(FlowVerdict::Allow) => policy.spec.action.kind == PolicyActionKind::Allow,
                Some(FlowVerdict::Shape) => {
                    policy.spec.action.kind == PolicyActionKind::Limit
                        && !policy.spec.selectors.clients.is_empty()
                }
                None => false,
            })
    })
}

async fn send_frame_with_shutdown(
    socket: &mut WebSocketStream<impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>,
    frame: &PolicyWireFrame,
    client_total_capability: Option<PolicyCapability>,
    shutdown: &AtomicBool,
) -> Result<bool> {
    tokio::select! {
        () = wait_for_shutdown(shutdown) => Ok(false),
        result = send_frame(socket, frame, client_total_capability) => result.map(|()| true),
    }
}

async fn send_frame(
    socket: &mut WebSocketStream<impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>,
    frame: &PolicyWireFrame,
    client_total_capability: Option<PolicyCapability>,
) -> Result<()> {
    let mut frame = frame.clone();
    match &mut frame {
        PolicyWireFrame::PolicyHealth { capabilities, .. }
        | PolicyWireFrame::PolicyAck { capabilities, .. } => {
            capabilities.client_total_limit = client_total_capability;
        }
        _ => {}
    }
    let bytes = frame
        .encode()
        .map_err(anyhow::Error::msg)
        .context("encode policy health or acknowledgement")?;
    socket
        .send(Message::Text(
            String::from_utf8_lossy(&bytes).into_owned().into(),
        ))
        .await
        .context("send policy frame")
}

#[cfg(feature = "qos-client-priority")]
async fn wait_priority_membership_change(
    rx: &mut Option<watch::Receiver<Option<Vec<(String, i32)>>>>,
) -> Option<Vec<(String, i32)>> {
    let Some(rx) = rx.as_mut() else {
        return std::future::pending().await;
    };
    if rx.changed().await.is_ok() {
        rx.borrow().clone()
    } else {
        std::future::pending().await
    }
}

#[cfg(not(feature = "qos-client-priority"))]
async fn wait_priority_membership_change() -> Option<Vec<(String, i32)>> {
    std::future::pending().await
}

async fn reconcile_loop(
    config: AgentConfig,
    boot_id: String,
    credentials: watch::Receiver<Option<Credentials>>,
    flow_bpf_ready: Arc<AtomicBool>,
    stream_connected: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    #[cfg(feature = "qos-client-priority")] priority_runtime: Option<Arc<Mutex<PriorityRuntime>>>,
    #[cfg(feature = "qos-client-priority")] mut priority_membership_rx: Option<
        watch::Receiver<Option<Vec<(String, i32)>>>,
    >,
) {
    let mut interval = tokio::time::interval(RECONCILE_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        #[cfg(feature = "qos-client-priority")]
        let next_membership = wait_priority_membership_change(&mut priority_membership_rx);
        #[cfg(not(feature = "qos-client-priority"))]
        let next_membership = wait_priority_membership_change();
        tokio::select! {
            observation = next_membership => {
                if shutdown.load(Ordering::Relaxed) { return; }
                #[cfg(feature = "qos-client-priority")]
                if let Some(observation) = observation
                    && let Some(runtime) = priority_runtime.as_ref()
                    && let Ok(mut runtime) = runtime.lock()
                    && let Err(error) = runtime.reconcile_bridge_membership(&observation)
                {
                    tracing::warn!(%error, "could not reconcile Priority QoS bridge membership after interface change");
                }
                #[cfg(not(feature = "qos-client-priority"))]
                let _ = observation;
            }
            _ = interval.tick() => {
                if shutdown.load(Ordering::Relaxed) { return; }
                if stream_connected.load(Ordering::Acquire) { continue; }
                if std::path::Path::new(&config.policy_disabled_path).exists() { continue; }
                let Some(credential) = credentials.borrow().clone() else { continue; };
                #[cfg(feature = "qos-client-priority")]
                let ack = if let Some(priority_runtime) = &priority_runtime {
                    let priority_ack = priority_runtime
                        .lock()
                        .ok()
                        .and_then(|mut runtime| runtime.reconcile_saved(
                            &credential.gateway_id,
                            &boot_id,
                            flow_bpf_ready.load(Ordering::Acquire),
                        ));
                    priority_ack
                } else {
                    let reconcile_config = config.clone();
                    let reconcile_gateway = credential.gateway_id.clone();
                    let reconcile_boot_id = boot_id.clone();
                    let reconcile_bpf_ready = flow_bpf_ready.load(Ordering::Acquire);
                    tokio::task::spawn_blocking(move || {
                        let Ok(Some(saved)) =
                            super::state::load_any(&reconcile_config.policy_state_path)
                        else {
                            return None;
                        };
                        if reconcile_gateway != saved.gateway_id {
                            return None;
                        }
                        executor::reconcile_saved_with_flow_capability(
                            &reconcile_config,
                            &saved.gateway_id,
                            &reconcile_boot_id,
                            reconcile_bpf_ready,
                        )
                    })
                    .await
                    .ok()
                    .flatten()
                };
                #[cfg(not(feature = "qos-client-priority"))]
                let ack = {
                    let reconcile_config = config.clone();
                    let reconcile_gateway = credential.gateway_id.clone();
                    let reconcile_boot_id = boot_id.clone();
                    let reconcile_bpf_ready = flow_bpf_ready.load(Ordering::Acquire);
                    tokio::task::spawn_blocking(move || {
                        let Ok(Some(saved)) =
                            super::state::load_any(&reconcile_config.policy_state_path)
                        else {
                            return None;
                        };
                        if reconcile_gateway != saved.gateway_id {
                            return None;
                        }
                        executor::reconcile_saved_with_flow_capability(
                            &reconcile_config,
                            &saved.gateway_id,
                            &reconcile_boot_id,
                            reconcile_bpf_ready,
                        )
                    })
                    .await
                    .ok()
                    .flatten()
                };
                if let Some(ack) = ack {
                    if matches!(ack, PolicyWireFrame::PolicyAck { status: netqmon_protocol::policy::PolicyAckStatus::Failed, .. }) {
                        tracing::debug!(gateway_id = credential.gateway_id, "local policy schedule reconciliation reported failure");
                    }
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(100)) => {
                if shutdown.load(Ordering::Relaxed) { return; }
            }
        }
    }
}

async fn wait_for_shutdown(shutdown: &AtomicBool) {
    while !shutdown.load(Ordering::Relaxed) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn jitter(delay: Duration) -> Duration {
    let mut random = [0u8; 2];
    if getrandom::fill(&mut random).is_err() {
        return delay;
    }
    let basis_points = u16::from_be_bytes(random) % 4_001;
    let multiplier = 8_000_u128 + u128::from(basis_points);
    let millis = delay.as_millis().saturating_mul(multiplier) / 10_000;
    Duration::from_millis(u64::try_from(millis).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn policy_frame_capability_extension_is_omitted_for_legacy_peer() {
        use futures_util::StreamExt as _;
        use netqmon_protocol::policy::{
            POLICY_WIRE_VERSION, PolicyCapabilities, PolicyCapability, PolicyWireFrame,
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let reader = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            let mut values = Vec::new();
            for _ in 0..2 {
                let text = socket.next().await.unwrap().unwrap().into_text().unwrap();
                values.push(serde_json::from_str::<serde_json::Value>(&text).unwrap());
            }
            values
        });
        let (mut socket, _) = tokio_tungstenite::connect_async(format!("ws://{address}"))
            .await
            .unwrap();
        let frame = PolicyWireFrame::PolicyHealth {
            wire_version: POLICY_WIRE_VERSION,
            gateway_id: "gw-test".into(),
            boot_id: "boot-test".into(),
            last_applied_revision: 0,
            controller_epoch: None,
            bundle_generation: None,
            checksum: None,
            capabilities: PolicyCapabilities::unsupported(),
            reported_at_ms: 1,
            emergency_disabled: false,
        };
        super::send_frame(&mut socket, &frame, None).await.unwrap();
        super::send_frame(&mut socket, &frame, Some(PolicyCapability::Unsupported))
            .await
            .unwrap();
        let values = reader.await.unwrap();
        assert!(
            values[0]["capabilities"]
                .get("client_total_limit")
                .is_none()
        );
        assert_eq!(
            values[1]["capabilities"]["client_total_limit"],
            "unsupported"
        );
    }

    #[test]
    fn total_limit_capability_is_sent_only_when_the_peer_negotiates_it() {
        use netqmon_protocol::policy::{POLICY_CAPABILITIES_HEADER, PolicyCapability};
        let mut headers = http::HeaderMap::new();
        assert_eq!(
            super::client_total_capability_for_peer(&headers, true),
            None
        );
        headers.insert(
            POLICY_CAPABILITIES_HEADER,
            "other, client-total-v1".parse().unwrap(),
        );
        assert_eq!(
            super::client_total_capability_for_peer(&headers, true),
            Some(PolicyCapability::Supported)
        );
        assert_eq!(
            super::client_total_capability_for_peer(&headers, false),
            Some(PolicyCapability::Unsupported)
        );
        headers.insert(
            POLICY_CAPABILITIES_HEADER,
            "client-total-v10".parse().unwrap(),
        );
        assert_eq!(
            super::client_total_capability_for_peer(&headers, true),
            None
        );
    }
    #[test]
    fn empty_alias_revoke_uses_the_current_priority_snapshot() {
        assert!(super::no_app_verdicts_for_empty_alias_revoke(
            true,
            Some(false)
        ));
        assert!(!super::no_app_verdicts_for_empty_alias_revoke(
            false,
            Some(true)
        ));
        assert!(!super::no_app_verdicts_for_empty_alias_revoke(true, None));
        assert!(super::no_app_verdicts_for_empty_alias_revoke(false, None));
    }

    #[test]
    fn exact_flow_identity_tracking_does_not_require_an_active_app_policy() {
        assert!(super::flow_identity_tracking_enabled(true, false));
        assert!(!super::flow_identity_tracking_enabled(false, false));
        assert!(!super::flow_identity_tracking_enabled(true, true));
    }

    #[test]
    fn application_limit_snapshot_requires_application_flow_identity() {
        use netqmon_protocol::policy::{PolicySnapshotEntry, PolicyWireFrame};

        let spec = serde_json::from_value(serde_json::json!({
            "schema_version": 1,
            "gateway_id": "gw-test",
            "name": "Application limit",
            "enabled": true,
            "selectors": {
                "clients": ["AA:BB:CC:DD:EE:FF"],
                "applications": ["netqmon_qos_test"],
                "categories": [],
                "min_application_confidence": 0.95
            },
            "network": { "scope": "internet", "direction": "both" },
            "action": { "type": "limit", "upload_bps": 2000000, "download_bps": 4000000 },
            "schedule": null
        }))
        .unwrap();
        let snapshot = PolicyWireFrame::snapshot(
            "gw-test".to_owned(),
            "00000000-0000-4000-8000-000000000002".to_owned(),
            1,
            1,
            1,
            1_000_000,
            vec![PolicySnapshotEntry {
                id: "00000000-0000-4000-8000-000000000001".to_owned(),
                spec,
            }],
            Vec::new(),
        )
        .unwrap();

        assert!(crate::policy::snapshot_has_enabled_application_verdicts(
            &snapshot
        ));
    }

    #[test]
    fn degraded_application_block_enables_verdicts_but_degraded_shaping_does_not() {
        use netqmon_protocol::policy::{PolicyCapabilities, PolicyCapability};
        let mut capabilities = PolicyCapabilities::unsupported();
        assert!(!super::application_verdict_capable(&capabilities));
        capabilities.application_block = PolicyCapability::Degraded;
        assert!(super::application_verdict_capable(&capabilities));
        capabilities.application_block = PolicyCapability::Unsupported;
        capabilities.application_limit = PolicyCapability::Degraded;
        assert!(!super::application_verdict_capable(&capabilities));
        capabilities.application_limit = PolicyCapability::Supported;
        assert!(super::application_verdict_capable(&capabilities));
    }

    #[cfg(feature = "qos-client-priority")]
    #[test]
    fn failed_priority_class_cleanup_is_reported_as_degraded_limit_ack() {
        use netqmon_protocol::policy::{
            PolicyAckStatus, PolicyCapabilities, PolicyCapability, PolicyResult,
            PolicyResultStatus, PolicySnapshotEntry, PolicyWireFrame,
        };

        let spec = serde_json::from_value(serde_json::json!({
            "schema_version": 1,
            "gateway_id": "gw-test",
            "name": "Application limit",
            "enabled": false,
            "selectors": {
                "clients": ["AA:BB:CC:DD:EE:FF"],
                "applications": ["netflix"],
                "categories": [],
                "min_application_confidence": 0.95
            },
            "network": { "scope": "internet", "direction": "both" },
            "action": { "type": "limit", "upload_bps": 2000000, "download_bps": 4000000 },
            "schedule": null
        }))
        .unwrap();
        let policy_id = "00000000-0000-4000-8000-000000000001";
        let snapshot = PolicyWireFrame::snapshot(
            "gw-test".to_owned(),
            "00000000-0000-4000-8000-000000000002".to_owned(),
            27,
            1,
            1,
            1_000_000,
            vec![PolicySnapshotEntry {
                id: policy_id.to_owned(),
                spec,
            }],
            Vec::new(),
        )
        .unwrap();
        let capabilities = PolicyCapabilities {
            client_block: PolicyCapability::Supported,
            client_limit: PolicyCapability::Supported,
            application_block: PolicyCapability::Supported,
            application_limit: PolicyCapability::Supported,
            client_total_limit: None,
        };
        let mut acknowledgement = crate::policy::executor::priority_policy_ack(
            &snapshot,
            "boot-test",
            capabilities,
            PolicyAckStatus::Applied,
            vec![PolicyResult {
                policy_id: policy_id.to_owned(),
                status: PolicyResultStatus::Disabled,
                reason_code: None,
                message: None,
                details: None,
            }],
        );

        super::mark_priority_class_cleanup_degraded(
            &mut acknowledgement,
            &snapshot,
            "tc class del failed",
        );

        let PolicyWireFrame::PolicyAck {
            status, results, ..
        } = acknowledgement
        else {
            panic!("expected policy acknowledgement");
        };
        assert_eq!(status, PolicyAckStatus::Partial);
        assert_eq!(results[0].status, PolicyResultStatus::Degraded);
        assert_eq!(
            results[0].reason_code.as_deref(),
            Some("priority_class_cleanup_failed")
        );
        assert!(
            results[0]
                .message
                .as_deref()
                .is_some_and(|message| message.contains("tc class del failed"))
        );
    }

    use super::*;
    use crate::flow::FlowKey;
    use crate::policy::shaper::{
        Direction, ManagedInterface, allocate_application_classes, allocate_classes,
    };

    fn flow_key(hook: u8, ifindex: u32) -> FlowKey {
        FlowKey {
            ip_version: 4,
            protocol: 6,
            direction: 0,
            hook,
            ifindex,
            source_address: [192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            destination_address: [198, 51, 100, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            source_port: 50_000,
            destination_port: 443,
        }
    }

    fn shaping_state() -> ShapingState {
        let mac = "aa:bb:cc:dd:ee:ff".to_owned();
        let clients = allocate_classes(
            "gw-test",
            Direction::Upload,
            "eth0",
            2,
            &std::collections::BTreeMap::from([(mac.clone(), 8_000_000)]),
            &[],
        )
        .unwrap();
        let applications = allocate_application_classes(
            "gw-test",
            Direction::Upload,
            "eth0",
            2,
            &std::collections::BTreeMap::from([(("policy-a".to_owned(), mac), 4_000_000)]),
            &clients,
            &[],
        )
        .unwrap();
        ShapingState {
            shared_egress: None,
            schema_version: 1,
            upload_interface: Some(ManagedInterface {
                shared_egress: false,
                name: "eth0".to_owned(),
                ifindex: 2,
                capacity_bps: 100_000_000,
                original_root_kind: "noqueue".to_owned(),
                clients,
                application_classes: applications,
            }),
            download_interface: None,
        }
    }

    #[test]
    fn retry_jitter_stays_within_twenty_percent() {
        let base = Duration::from_secs(10);
        for _ in 0..100 {
            let result = jitter(base);
            assert!(result >= Duration::from_secs(8));
            assert!(result <= Duration::from_millis(12_000));
        }
    }

    #[test]
    fn shape_commands_tag_only_managed_egress_aliases_for_the_selected_client_and_policy() {
        let shaping = shaping_state();
        let aliases = [flow_key(1, 1), flow_key(2, 2)];
        let policy_ids = vec!["policy-a".to_owned()];
        let tags = application_shape_tags(
            &shaping,
            &aliases,
            "AA:BB:CC:DD:EE:FF",
            &policy_ids,
            &|_| None,
            &[],
        )
        .unwrap();
        assert_eq!(tags.len(), 1);
        assert_eq!(tags[0].0, aliases[1]);
        assert_eq!(
            Some(tags[0].1),
            shaping
                .upload_interface
                .as_ref()
                .unwrap()
                .application_classes
                .first()
                .map(|class| u32::from(class.tag))
        );
        assert!(
            application_shape_tags(
                &shaping,
                &aliases,
                "00:11:22:33:44:55",
                &policy_ids,
                &|_| None,
                &[],
            )
            .is_none()
        );
        assert!(
            application_shape_tags(
                &shaping,
                &aliases,
                "aa:bb:cc:dd:ee:ff",
                &["another-policy".to_owned()],
                &|_| None,
                &[],
            )
            .is_none()
        );
    }

    #[test]
    fn shared_wan_application_upload_is_tagged_on_verified_lan_ingress() {
        let shaping = shaping_state();
        let ingress = flow_key(1, 1);
        let unrelated = flow_key(1, 3);
        let tags = application_shape_tags(
            &shaping,
            &[ingress.clone(), unrelated],
            "aa:bb:cc:dd:ee:ff",
            &["policy-a".into()],
            &|_| Some(Direction::Upload),
            &[1],
        )
        .unwrap();
        assert_eq!(tags.len(), 1);
        assert_eq!(tags[0].0, ingress);
        assert_eq!(
            tags[0].1,
            u32::from(shaping.upload_interface.unwrap().application_classes[0].tag)
        );
        assert!(
            application_shape_tags(
                &shaping_state(),
                &[flow_key(1, 1)],
                "aa:bb:cc:dd:ee:ff",
                &["policy-a".into()],
                &|_| Some(Direction::Download),
                &[1]
            )
            .is_none()
        );
    }

    #[test]
    fn shared_interface_aliases_select_application_classes_by_normalized_direction() {
        let mut shaping = shaping_state();
        let mut shared = shaping.upload_interface.take().unwrap();
        shared.shared_egress = true;
        let mut download = shared.application_classes[0].clone();
        download.direction = Direction::Download;
        download.tag = 2;
        shared.application_classes.push(download);
        let upload_tag = shared.application_classes[0].tag;
        shaping.shared_egress = Some(shared);
        let up = flow_key(2, 2);
        let mut down = up.clone();
        down.source_port += 1;
        let aliases = [up.clone(), down.clone()];
        let policy_ids = vec!["policy-a".to_owned()];
        let tags = application_shape_tags(
            &shaping,
            &aliases,
            "AA:BB:CC:DD:EE:FF",
            &policy_ids,
            &|key| {
                Some(if key == &up {
                    Direction::Upload
                } else {
                    Direction::Download
                })
            },
            &[],
        )
        .unwrap();
        assert_eq!(tags, vec![(up, u32::from(upload_tag)), (down, 2)]);
        assert!(
            application_shape_tags(
                &shaping,
                &aliases,
                "AA:BB:CC:DD:EE:FF",
                &policy_ids,
                &|_| None,
                &[],
            )
            .is_none()
        );
    }

    #[test]
    fn block_aliases_cover_both_hooks_and_directions() {
        let alias = flow_key(2, 2);
        let aliases = block_aliases_for_both_directions_and_hooks(std::slice::from_ref(&alias));
        assert_eq!(aliases.len(), 4);
        assert!(aliases.contains(&alias));

        let mut same_tuple_ingress = alias.clone();
        same_tuple_ingress.hook = 1;
        assert!(aliases.contains(&same_tuple_ingress));

        let mut reverse_ingress = alias.clone();
        std::mem::swap(
            &mut reverse_ingress.source_address,
            &mut reverse_ingress.destination_address,
        );
        std::mem::swap(
            &mut reverse_ingress.source_port,
            &mut reverse_ingress.destination_port,
        );
        reverse_ingress.hook = 1;
        assert!(aliases.contains(&reverse_ingress));

        let mut reverse_egress = reverse_ingress;
        reverse_egress.hook = 2;
        assert!(aliases.contains(&reverse_egress));
    }

    #[test]
    fn missing_proxy_return_alias_is_partial_not_applied() {
        use netqmon_protocol::policy::FlowAckStatus;

        assert_eq!(
            block_ack_status(false, true, false),
            (
                FlowAckStatus::Partial,
                Some("proxy_return_path_unresolved".to_owned())
            )
        );
        assert_eq!(
            block_ack_status(true, false, false),
            (
                FlowAckStatus::Partial,
                Some("proxy_alias_capacity_exceeded".to_owned())
            )
        );
        assert_eq!(
            block_ack_status(false, false, false).0,
            FlowAckStatus::Applied
        );
    }

    #[test]
    fn block_aliases_keep_observed_upload_and_download_tuples() {
        let upload = flow_key(1, 2);
        let mut download = upload.clone();
        std::mem::swap(
            &mut download.source_address,
            &mut download.destination_address,
        );
        std::mem::swap(&mut download.source_port, &mut download.destination_port);
        download.hook = 2;
        let aliases =
            block_aliases_for_both_directions_and_hooks(&[upload.clone(), download.clone()]);
        assert!(aliases.contains(&upload));
        assert!(aliases.contains(&download));
        assert_eq!(aliases.len(), 4);
    }

    #[cfg(feature = "qos-client-priority")]
    #[test]
    fn incomplete_shape_coverage_is_partial_not_applied() {
        use netqmon_protocol::policy::FlowAckStatus;

        let (status, reason) = shape_coverage_status(false);
        assert_eq!(status, FlowAckStatus::Applied);
        assert!(reason.is_none());

        let (status, reason) = shape_coverage_status(true);
        assert_eq!(status, FlowAckStatus::Partial);
        assert_eq!(reason.as_deref(), Some("partial_alias_coverage"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn policy_receiver_stop_exits_promptly_during_hung_websocket_handshake() {
        use std::net::TcpListener;
        use std::sync::mpsc;
        use std::time::Instant;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (accepted_tx, accepted_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let server = thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
            let _ = accepted_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(15));
        });

        let dir = tempfile::tempdir().unwrap();
        let config = AgentConfig {
            controller_url: format!("http://{address}"),
            policy_ws_url: Some(format!("ws://{address}/v1/agent/policies/stream")),
            policy_state_path: dir.path().join("policy.json"),
            policy_disabled_path: dir.path().join("disabled"),
            ..AgentConfig::default()
        };
        let (_tx, credentials) = watch::channel(Some(Credentials {
            gateway_id: "gw-test".into(),
            agent_token: "token-test".into(),
        }));
        let shutdown = Arc::new(AtomicBool::new(false));
        let receiver = PolicyReceiver::spawn(
            config,
            "boot-test".into(),
            credentials,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
            Arc::new(Mutex::new(PolicyFlowAliasCache::default())),
            Arc::new(std::sync::RwLock::new(Arc::new(
                crate::conntrack::ConntrackContext::default(),
            ))),
            Arc::new(TopologyContext::default()),
            FlowVerdictWriter::unavailable(),
            Arc::new(AtomicBool::new(false)),
            Arc::clone(&shutdown),
            #[cfg(feature = "qos-client-priority")]
            None,
            #[cfg(feature = "qos-client-priority")]
            None,
        );

        accepted_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("policy receiver should connect to mock hung WebSocket server");

        let started = Instant::now();
        receiver.stop();
        let elapsed = started.elapsed();

        let _ = release_tx.send(());
        let _ = server.join();
        assert!(
            elapsed < Duration::from_secs(2),
            "PolicyReceiver::stop took {elapsed:?} during hung WebSocket handshake"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn send_frame_with_shutdown_returns_false_immediately_when_shutdown_is_set() {
        use netqmon_protocol::policy::{POLICY_WIRE_VERSION, PolicyCapabilities};
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result = runtime.block_on(async {
            let (client_io, _server_io) = tokio::io::duplex(64);
            let mut socket = WebSocketStream::from_raw_socket(
                client_io,
                tokio_tungstenite::tungstenite::protocol::Role::Client,
                None,
            )
            .await;
            let frame = PolicyWireFrame::PolicyHealth {
                wire_version: POLICY_WIRE_VERSION,
                gateway_id: "gw-1".into(),
                boot_id: "boot-1".into(),
                last_applied_revision: 0,
                controller_epoch: None,
                bundle_generation: None,
                checksum: None,
                capabilities: PolicyCapabilities::unsupported(),
                reported_at_ms: 1,
                emergency_disabled: false,
            };
            let shutdown = AtomicBool::new(true);
            send_frame_with_shutdown(&mut socket, &frame, None, &shutdown)
                .await
                .unwrap()
        });
        assert!(!result);
    }

    #[test]
    fn application_shape_tags_match_bridge_download_and_two_port_wan_upload_aliases() {
        use super::super::shaper::{ApplicationClass, ClientClass, Direction, ManagedInterface};

        let make_app = |direction, interface: &str, ifindex, tag| ApplicationClass {
            policy_id: "app-policy".to_owned(),
            gateway_id: "gw".to_owned(),
            mac: "aa:bb:cc:dd:ee:ff".to_owned(),
            direction,
            interface: interface.to_owned(),
            ifindex,
            tag,
            class_minor: 2000,
            parent_class_minor: 101,
            rate_bps: 2_000_000,
        };
        let make_client = |direction, interface: &str, ifindex| ClientClass {
            gateway_id: "gw".to_owned(),
            mac: "aa:bb:cc:dd:ee:ff".to_owned(),
            direction,
            interface: interface.to_owned(),
            ifindex,
            tag: 1,
            class_minor: 101,
            leaf_minor: 1001,
            rate_bps: 10_000_000,
            has_total_budget: true,
        };
        let shaping = ShapingState {
            schema_version: 1,
            upload_interface: Some(ManagedInterface {
                shared_egress: false,
                name: "wan0".to_owned(),
                ifindex: 4,
                capacity_bps: 100_000_000,
                original_root_kind: "fq_codel".to_owned(),
                clients: vec![make_client(Direction::Upload, "wan0", 4)],
                application_classes: vec![make_app(Direction::Upload, "wan0", 4, 7)],
            }),
            download_interface: Some(ManagedInterface {
                shared_egress: false,
                name: "br-lan".to_owned(),
                ifindex: 5,
                capacity_bps: 100_000_000,
                original_root_kind: "noqueue".to_owned(),
                clients: vec![make_client(Direction::Download, "br-lan", 5)],
                application_classes: vec![make_app(Direction::Download, "br-lan", 5, 9)],
            }),
            shared_egress: None,
        };
        let br_download = crate::flow::FlowKey {
            ip_version: 4,
            protocol: 6,
            direction: 0,
            hook: 2,
            ifindex: 5,
            source_address: [198, 51, 100, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            destination_address: [192, 168, 1, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            source_port: 443,
            destination_port: 50_000,
        };
        let wan_upload = crate::flow::FlowKey {
            ip_version: 4,
            protocol: 6,
            direction: 0,
            hook: 2,
            ifindex: 4,
            source_address: [203, 0, 113, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            destination_address: [198, 51, 100, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            source_port: 60_000,
            destination_port: 443,
        };
        let tags = application_shape_tags(
            &shaping,
            &[br_download.clone(), wan_upload.clone()],
            "aa:bb:cc:dd:ee:ff",
            &["app-policy".to_owned()],
            &|alias| {
                if alias.ifindex == 4 {
                    Some(Direction::Upload)
                } else {
                    Some(Direction::Download)
                }
            },
            &[],
        )
        .expect("both br-lan download and wan0 upload aliases must match");
        assert_eq!(tags, vec![(br_download, 9), (wan_upload, 7)]);
    }
}
