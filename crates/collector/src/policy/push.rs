use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::ws::{CloseFrame, Message, WebSocket};
use futures_util::StreamExt as _;
use netqmon_protocol::policy::{
    FlowAckStatus, FlowCommandOperation, POLICY_MAX_FRAME_BYTES, PolicyWireFrame,
};
use serde::Serialize;
use tokio::sync::{Notify, watch};
use tokio::time::{Duration, Instant};

use super::compiler::compile_snapshot;
use super::service::{PolicyService, SessionIdentity, SessionWrite};
use super::{PolicyPreviewRequest, evaluate_preview, flow_verdict_expiry};

const PING_INTERVAL: Duration = Duration::from_secs(20);
const ACTIVITY_TIMEOUT: Duration = Duration::from_secs(60);
const FLOW_COMMAND_QUEUE_CAPACITY: usize = 64;
const FLOW_COMMAND_STATE_CAPACITY: usize = 16_384;
const FLOW_COMMAND_IN_FLIGHT_CAPACITY: usize = 64;
const FLOW_COMMAND_RETRY_AFTER: Duration = Duration::from_secs(5);
const FLOW_COMMAND_MAX_ATTEMPTS: u8 = 3;
const FLOW_EVALUATION_CONTEXT_TTL_MS: i64 = 300_000;
const FLOW_FAILURE_BREAKDOWN_CAPACITY: usize = 32;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub(crate) struct FlowEnforcementStats {
    pub active_enforced_flows: usize,
    pub in_flight_commands: usize,
    pub pending_commands: usize,
    pub partial_alias_retries: usize,
    pub ack_applied: u64,
    pub ack_partial: u64,
    pub ack_unsupported: u64,
    pub ack_failed: u64,
    pub ack_expired: u64,
    pub partial_alias_coverage_count: u64,
    pub failure_breakdown: BTreeMap<String, u64>,
    pub last_flow_ack_at_ms: Option<i64>,
}

#[derive(Clone, Debug, Default)]
struct FlowAckCounters {
    ack_applied: u64,
    ack_partial: u64,
    ack_unsupported: u64,
    ack_failed: u64,
    ack_expired: u64,
    partial_alias_coverage_count: u64,
    failure_breakdown: BTreeMap<String, u64>,
    last_flow_ack_at_ms: Option<i64>,
}

#[derive(Clone)]
pub(crate) struct PolicyHub {
    inner: Arc<PolicyHubInner>,
}

struct PolicyHubInner {
    controller_epoch: String,
    next_session_id: AtomicU64,
    next_flow_context_generation: AtomicU64,
    gateways: Mutex<HashMap<String, GatewayState>>,
}

struct GatewayState {
    generation: u64,
    bundle: Option<Arc<PublishedBundle>>,
    updates: watch::Sender<Option<Arc<PublishedBundle>>>,
    session: Option<ActiveSession>,
    session_boot_id: Option<String>,
    flow_boot_id: Option<String>,
    flow_pending: HashMap<String, PolicyWireFrame>,
    flow_queue: VecDeque<String>,
    flow_queued: HashSet<String>,
    flow_states: HashMap<String, PolicyWireFrame>,
    flow_evaluation_contexts: HashMap<String, FlowEvaluationContext>,
    flow_in_flight: HashMap<String, InFlightFlowCommand>,
    flow_attempts: HashMap<String, u8>,
    flow_partial_retries: HashMap<String, DelayedPartialRetry>,
    flow_notify: Arc<Notify>,
    flow_capabilities: Option<SessionFlowCapabilities>,
    flow_ack_counters: FlowAckCounters,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SessionFlowCapabilities {
    session_id: u64,
    revision: u64,
    block_supported: bool,
    limit_supported: bool,
}

impl SessionFlowCapabilities {
    fn applies_to(self, active_session_id: Option<u64>, revision: Option<u64>) -> bool {
        active_session_id == Some(self.session_id) && revision == Some(self.revision)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AgentBootLatch {
    StaleSession,
    Unchanged,
    Changed,
}

#[derive(Clone)]
struct FlowEvaluationContext {
    generation: u64,
    boot_id: String,
    policy_flow_id: String,
    protocol: u32,
    request: PolicyPreviewRequest,
    expires_at_ms: i64,
}

struct InFlightFlowCommand {
    key: String,
    frame: PolicyWireFrame,
    sent_at: Instant,
    attempts: u8,
}

struct DelayedPartialRetry {
    command_id: String,
    retry_at: Instant,
}

struct ActiveSession {
    id: u64,
    cancelled: watch::Sender<bool>,
}

#[derive(Clone)]
pub(crate) struct PublishedBundle {
    pub(crate) frame: PolicyWireFrame,
    bytes: Arc<Vec<u8>>,
}

pub(crate) struct AgentSession {
    pub(crate) gateway_id: String,
    pub(crate) id: u64,
    connection_epoch: String,
    updates: watch::Receiver<Option<Arc<PublishedBundle>>>,
    cancelled: watch::Receiver<bool>,
    flow_notify: Arc<Notify>,
}

impl AgentSession {
    pub(crate) fn identity(&self) -> SessionIdentity<'_> {
        SessionIdentity::new(&self.connection_epoch, self.id)
    }
}

impl PublishedBundle {
    pub(crate) fn bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }
}

impl PolicyHub {
    pub(crate) fn new() -> Self {
        Self {
            inner: Arc::new(PolicyHubInner {
                controller_epoch: uuid::Uuid::new_v4().to_string(),
                next_session_id: AtomicU64::new(1),
                next_flow_context_generation: AtomicU64::new(1),
                gateways: Mutex::new(HashMap::new()),
            }),
        }
    }

    pub(crate) fn controller_epoch(&self) -> &str {
        &self.inner.controller_epoch
    }

    pub(crate) fn connected_gateway_ids(&self) -> Vec<String> {
        self.inner
            .gateways
            .lock()
            .map(|gateways| {
                gateways
                    .iter()
                    .filter(|(_, state)| state.session.is_some())
                    .map(|(gateway_id, _)| gateway_id.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    pub(crate) fn refresh_gateway(
        &self,
        service: &PolicyService,
        gateway_id: &str,
        force_new_generation: bool,
    ) -> Result<Arc<PublishedBundle>, String> {
        let now = now_ms();
        let (revision, policies) = service
            .snapshot(gateway_id)
            .map_err(|error| format!("read policy snapshot: {error:?}"))?;
        let mut gateways = self
            .inner
            .gateways
            .lock()
            .map_err(|_| "policy hub is unavailable".to_owned())?;
        let state = gateway_state(&mut gateways, gateway_id);
        if let Some(bundle) = &state.bundle {
            let current_revision = bundle.frame.snapshot_identity().map(|identity| identity.2);
            if current_revision.is_some_and(|current| current > revision) {
                return Ok(Arc::clone(bundle));
            }
        }
        if !force_new_generation {
            if let Some(bundle) = &state.bundle {
                let identity = bundle.frame.snapshot_identity();
                let current_revision = identity.map(|identity| identity.2);
                let valid_until = match &bundle.frame {
                    PolicyWireFrame::PolicySnapshot { valid_until_ms, .. } => *valid_until_ms,
                    _ => 0,
                };
                if current_revision == Some(revision) && now < valid_until {
                    return Ok(Arc::clone(bundle));
                }
            }
        }
        let generation = state
            .generation
            .checked_add(1)
            .ok_or_else(|| "policy bundle generation exhausted".to_owned())?;
        let frame = compile_snapshot(
            gateway_id,
            &self.inner.controller_epoch,
            generation,
            now,
            revision,
            policies,
        )?;
        let bytes = Arc::new(frame.encode()?);
        let bundle = Arc::new(PublishedBundle { frame, bytes });
        if let Some((_, epoch, next_revision, _, _)) = bundle.frame.snapshot_identity() {
            let old_revision = state
                .bundle
                .as_ref()
                .and_then(|current| current.frame.snapshot_identity())
                .map(|identity| identity.2);
            if old_revision.is_some_and(|old| old != next_revision) {
                state.revoke_active_flow_states(epoch, next_revision, now);
                state.flow_capabilities = None;
            }
        }
        state.generation = generation;
        state.bundle = Some(Arc::clone(&bundle));
        state.updates.send_replace(Some(Arc::clone(&bundle)));
        Ok(bundle)
    }

    pub(crate) fn replace_session_after_upgrade(
        &self,
        gateway_id: &str,
    ) -> Result<AgentSession, String> {
        let mut gateways = self
            .inner
            .gateways
            .lock()
            .map_err(|_| "policy hub is unavailable".to_owned())?;
        let id = self.inner.next_session_id.load(Ordering::Relaxed);
        if id > i64::MAX as u64 {
            return Err("policy connection id exhausted".to_owned());
        }
        self.inner.next_session_id.store(id + 1, Ordering::Relaxed);
        let state = gateway_state(&mut gateways, gateway_id);
        if let Some(old) = state.session.take() {
            old.cancelled.send_replace(true);
        }
        let (cancelled, cancel_receiver) = watch::channel(false);
        state.session = Some(ActiveSession { id, cancelled });
        state.session_boot_id = None;
        state.clear_flow_delivery();
        Ok(AgentSession {
            gateway_id: gateway_id.to_owned(),
            id,
            connection_epoch: self.inner.controller_epoch.clone(),
            updates: state.updates.subscribe(),
            cancelled: cancel_receiver,
            flow_notify: Arc::clone(&state.flow_notify),
        })
    }

    pub(crate) fn latch_agent_boot_result(
        &self,
        session: &AgentSession,
        boot_id: &str,
    ) -> AgentBootLatch {
        let Ok(mut gateways) = self.inner.gateways.lock() else {
            return AgentBootLatch::StaleSession;
        };
        let Some(state) = gateways.get_mut(&session.gateway_id) else {
            return AgentBootLatch::StaleSession;
        };
        if !state
            .session
            .as_ref()
            .is_some_and(|active| active.id == session.id)
        {
            return AgentBootLatch::StaleSession;
        }
        let first_latch = state.session_boot_id.is_none();
        let boot_changed = state.flow_boot_id.as_deref() != Some(boot_id);
        if boot_changed {
            state.clear_flow_commands();
            state.flow_capabilities = None;
        }
        state.session_boot_id = Some(boot_id.to_owned());
        state.flow_boot_id = Some(boot_id.to_owned());
        if first_latch && !boot_changed {
            state.requeue_flow_states(now_ms());
        }
        if boot_changed {
            AgentBootLatch::Changed
        } else {
            AgentBootLatch::Unchanged
        }
    }

    pub(crate) fn latch_agent_boot(&self, session: &AgentSession, boot_id: &str) -> bool {
        matches!(
            self.latch_agent_boot_result(session, boot_id),
            AgentBootLatch::Changed
        )
    }

    /// Refresh still-active flow verdicts before their short BPF expiry.
    ///
    /// FlowCommand expiry is intentionally short (30s for UDP, 120s for TCP).
    /// Classification only runs when a flow sample arrives, so a long-lived
    /// video flow would otherwise lose its block while the TCP connection is
    /// still active. `queue_flow_command_for_context` deduplicates refreshes
    /// until the previous command is near half-life.
    pub(crate) fn refresh_active_flow_commands(&self, session: &AgentSession) {
        let now = now_ms();
        let gateway_id = session.gateway_id.as_str();
        let (bundle, contexts, block_supported, limit_supported) = {
            let Ok(mut gateways) = self.inner.gateways.lock() else {
                return;
            };
            let Some(state) = gateways.get_mut(gateway_id) else {
                return;
            };
            if !state
                .session
                .as_ref()
                .is_some_and(|active| active.id == session.id)
            {
                return;
            }
            state
                .flow_evaluation_contexts
                .retain(|_, context| context.expires_at_ms > now);
            let Some(bundle) = state.bundle.clone() else {
                return;
            };
            let revision = bundle.frame.snapshot_identity().map(|identity| identity.2);
            let Some(capabilities) = state
                .flow_capabilities
                .filter(|capabilities| capabilities.applies_to(Some(session.id), revision))
            else {
                return;
            };
            (
                bundle,
                state
                    .flow_evaluation_contexts
                    .values()
                    .cloned()
                    .collect::<Vec<_>>(),
                capabilities.block_supported,
                capabilities.limit_supported,
            )
        };

        for context in contexts {
            if let Some(command) =
                flow_command_for_context(&bundle, &context, block_supported, limit_supported, now)
            {
                if let Err(error) = self.queue_flow_command_for_context(command, context.generation)
                {
                    tracing::warn!(
                        gateway_id,
                        policy_flow_id = context.policy_flow_id,
                        %error,
                        "could not refresh active flow verdict"
                    );
                }
            }
        }
    }

    pub(crate) fn current_bundle(&self, gateway_id: &str) -> Option<Arc<PublishedBundle>> {
        self.inner
            .gateways
            .lock()
            .ok()
            .and_then(|gateways| gateways.get(gateway_id)?.bundle.clone())
    }

    pub(crate) fn record_flow_capabilities(
        &self,
        session: &AgentSession,
        revision: u64,
        capabilities: &netqmon_protocol::policy::PolicyCapabilities,
    ) {
        let now = now_ms();
        let gateway_id = session.gateway_id.as_str();
        let (bundle, contexts, block_supported, limit_supported) = {
            let Ok(mut gateways) = self.inner.gateways.lock() else {
                return;
            };
            let Some(state) = gateways.get_mut(&session.gateway_id) else {
                return;
            };
            if !state
                .session
                .as_ref()
                .is_some_and(|active| active.id == session.id)
            {
                return;
            }
            let block_supported = capabilities.application_block
                != netqmon_protocol::policy::PolicyCapability::Unsupported;
            let limit_supported = capabilities.application_limit
                == netqmon_protocol::policy::PolicyCapability::Supported;
            state
                .flow_evaluation_contexts
                .retain(|_, context| context.expires_at_ms > now);
            let Some(bundle) = state.bundle.clone().filter(|bundle| {
                bundle
                    .frame
                    .snapshot_identity()
                    .is_some_and(|identity| identity.2 == revision)
            }) else {
                return;
            };
            state.flow_capabilities = Some(SessionFlowCapabilities {
                session_id: session.id,
                revision,
                block_supported,
                limit_supported,
            });
            (
                bundle,
                state
                    .flow_evaluation_contexts
                    .values()
                    .cloned()
                    .collect::<Vec<_>>(),
                block_supported,
                limit_supported,
            )
        };

        for context in contexts {
            if let Some(command) =
                flow_command_for_context(&bundle, &context, block_supported, limit_supported, now)
            {
                if let PolicyWireFrame::FlowCommand {
                    config_revision,
                    command_id,
                    policy_flow_id,
                    verdict,
                    policy_ids,
                    issued_at_ms,
                    ..
                } = &command
                {
                    let verdict = match verdict {
                        Some(netqmon_protocol::policy::FlowVerdict::Block) => "Block",
                        Some(netqmon_protocol::policy::FlowVerdict::Allow) => "Allow",
                        Some(netqmon_protocol::policy::FlowVerdict::Shape) => "Shape",
                        None => "None",
                    };
                    tracing::debug!(
                        gateway_id,
                        boot_id = context.boot_id,
                        config_revision,
                        command_id,
                        policy_flow_id,
                        verdict,
                        policy_ids = ?policy_ids,
                        issued_at_ms,
                        "re-evaluated active flow after policy acknowledgement"
                    );
                }
                if let Err(error) = self.queue_flow_command_for_context(command, context.generation)
                {
                    tracing::warn!(gateway_id, policy_flow_id = context.policy_flow_id, %error,
                        "could not re-evaluate active flow after policy acknowledgement");
                }
            }
        }
    }

    pub(crate) fn remember_flow_context(
        &self,
        gateway_id: &str,
        boot_id: &str,
        policy_flow_id: &str,
        protocol: u32,
        request: PolicyPreviewRequest,
        now: i64,
    ) -> Option<u64> {
        let key = flow_command_key(boot_id, policy_flow_id);
        let mut generation = self
            .inner
            .next_flow_context_generation
            .load(Ordering::Relaxed);
        let generation = loop {
            let next = generation.checked_add(1)?;
            match self
                .inner
                .next_flow_context_generation
                .compare_exchange_weak(generation, next, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => break generation,
                Err(current) => generation = current,
            }
        };
        let Ok(mut gateways) = self.inner.gateways.lock() else {
            return None;
        };
        let state = gateway_state(&mut gateways, gateway_id);
        if is_stale_flow_command_boot(state, &boot_id) {
            return None;
        }
        if state
            .flow_boot_id
            .as_deref()
            .is_some_and(|current| current != boot_id)
        {
            state.clear_flow_commands();
        }
        state.flow_boot_id = Some(boot_id.to_owned());
        state.session_boot_id = Some(boot_id.to_owned());
        if !state.flow_evaluation_contexts.contains_key(&key)
            && state.flow_evaluation_contexts.len() >= FLOW_COMMAND_STATE_CAPACITY
        {
            state
                .flow_evaluation_contexts
                .retain(|_, context| context.expires_at_ms > now);
            if state.flow_evaluation_contexts.len() >= FLOW_COMMAND_STATE_CAPACITY {
                return None;
            }
        }
        state.flow_evaluation_contexts.insert(
            key,
            FlowEvaluationContext {
                generation,
                boot_id: boot_id.to_owned(),
                policy_flow_id: policy_flow_id.to_owned(),
                protocol,
                request,
                expires_at_ms: now.saturating_add(FLOW_EVALUATION_CONTEXT_TTL_MS),
            },
        );
        Some(generation)
    }

    pub(crate) fn forget_flow_context(
        &self,
        gateway_id: &str,
        boot_id: &str,
        policy_flow_id: &str,
    ) {
        let key = flow_command_key(boot_id, policy_flow_id);
        if let Ok(mut gateways) = self.inner.gateways.lock()
            && let Some(state) = gateways.get_mut(gateway_id)
        {
            state.flow_evaluation_contexts.remove(&key);
        }
    }

    pub(crate) fn flow_capabilities(&self, gateway_id: &str) -> (bool, bool) {
        let Ok(gateways) = self.inner.gateways.lock() else {
            return (false, false);
        };
        let Some(state) = gateways.get(gateway_id) else {
            return (false, false);
        };
        let revision = state
            .bundle
            .as_ref()
            .and_then(|bundle| bundle.frame.snapshot_identity())
            .map(|identity| identity.2);
        let active_session_id = state.session.as_ref().map(|session| session.id);
        state
            .flow_capabilities
            .filter(|capabilities| capabilities.applies_to(active_session_id, revision))
            .map_or((false, false), |capabilities| {
                (capabilities.block_supported, capabilities.limit_supported)
            })
    }

    pub(crate) fn queue_flow_command(&self, mut frame: PolicyWireFrame) -> Result<(), String> {
        self.queue_flow_command_inner(&mut frame, None)
    }

    pub(crate) fn queue_flow_command_for_context(
        &self,
        mut frame: PolicyWireFrame,
        context_generation: u64,
    ) -> Result<(), String> {
        self.queue_flow_command_inner(&mut frame, Some(context_generation))
    }

    fn queue_flow_command_inner(
        &self,
        frame: &mut PolicyWireFrame,
        expected_context_generation: Option<u64>,
    ) -> Result<(), String> {
        frame.validate()?;
        let (
            gateway_id,
            boot_id,
            controller_epoch,
            config_revision,
            policy_flow_id,
            requested_issued_at,
            requested_expires_at,
        ) = match &*frame {
            PolicyWireFrame::FlowCommand {
                gateway_id,
                boot_id,
                controller_epoch,
                config_revision,
                policy_flow_id,
                issued_at_ms,
                expires_at_ms,
                ..
            } => (
                gateway_id.clone(),
                boot_id.clone(),
                controller_epoch.clone(),
                *config_revision,
                policy_flow_id.clone(),
                *issued_at_ms,
                *expires_at_ms,
            ),
            _ => return Err("expected a flow_command frame".to_owned()),
        };
        let key = flow_command_key(&boot_id, &policy_flow_id);
        let mut gateways = self
            .inner
            .gateways
            .lock()
            .map_err(|_| "policy hub is unavailable".to_owned())?;
        let state = gateway_state(&mut gateways, &gateway_id);
        if is_stale_flow_command_boot(state, &boot_id) {
            return Ok(());
        }
        if let Some(bundle) = &state.bundle {
            let Some((expected_gateway, expected_epoch, expected_revision, _, _)) =
                bundle.frame.snapshot_identity()
            else {
                return Err("current policy bundle has no snapshot identity".to_owned());
            };
            if expected_gateway != gateway_id.as_str()
                || expected_epoch != controller_epoch.as_str()
                || expected_revision != config_revision
            {
                return Err("stale_flow_command_snapshot".to_owned());
            }
        }
        if let Some(generation) = expected_context_generation {
            if is_stale_flow_context(state, &key, &boot_id, generation) {
                return Ok(());
            }
        }
        if state
            .flow_boot_id
            .as_deref()
            .is_some_and(|current| current != boot_id)
        {
            state.clear_flow_commands();
        }
        state.flow_boot_id = Some(boot_id);
        if let Some(previous) = state.flow_states.get(&key)
            && same_flow_decision(previous, &frame)
            && flow_command_expires_at(previous).is_some_and(|expires| {
                let refresh_margin = flow_command_lifetime(previous).unwrap_or(30_000) / 2;
                expires > requested_issued_at.saturating_add(refresh_margin)
            })
        {
            return Ok(());
        }
        if let Some(previous_issued) = state.flow_states.get(&key).and_then(flow_command_issued_at)
        {
            let ttl = requested_expires_at.saturating_sub(requested_issued_at);
            if let PolicyWireFrame::FlowCommand {
                issued_at_ms,
                expires_at_ms,
                ..
            } = &mut *frame
            {
                *issued_at_ms = (*issued_at_ms).max(previous_issued.saturating_add(1));
                *expires_at_ms = issued_at_ms.saturating_add(ttl);
            }
        }
        if !state.flow_states.contains_key(&key)
            && state.flow_states.len() >= FLOW_COMMAND_STATE_CAPACITY
        {
            tracing::warn!(gateway_id, policy_flow_id, "flow command state is full");
            return Err("flow_command_backpressure".to_owned());
        }
        if let Some(retry) = state.flow_partial_retries.remove(&key) {
            state.flow_attempts.remove(&retry.command_id);
        }
        state.flow_states.insert(key.clone(), frame.clone());
        if let Some(previous) = state.flow_pending.insert(key.clone(), frame.clone())
            && let Some(previous_id) = flow_command_id(&previous)
            && Some(previous_id) != flow_command_id(frame)
            && !state.flow_in_flight.contains_key(previous_id)
        {
            state.flow_attempts.remove(previous_id);
        }
        state.fill_flow_queue();
        let notify = Arc::clone(&state.flow_notify);
        drop(gateways);
        notify.notify_one();
        Ok(())
    }

    pub(crate) fn revoke_flow_if_active(
        &self,
        gateway_id: &str,
        boot_id: &str,
        controller_epoch: &str,
        config_revision: u64,
        policy_flow_id: &str,
        now: i64,
    ) -> Result<bool, String> {
        let key = flow_command_key(boot_id, policy_flow_id);
        let is_active = self
            .inner
            .gateways
            .lock()
            .ok()
            .and_then(|gateways| {
                gateways
                    .get(gateway_id)?
                    .flow_states
                    .get(&key)
                    .map(|frame| {
                        matches!(
                            frame,
                            PolicyWireFrame::FlowCommand {
                                operation: FlowCommandOperation::Upsert,
                                ..
                            }
                        )
                    })
            })
            .unwrap_or(false);
        if !is_active {
            return Ok(false);
        }
        let command_id = uuid::Uuid::new_v4().to_string();
        tracing::debug!(
            target: "netqmon_collector::policy::flow_trace",
            gateway_id,
            boot_id,
            config_revision,
            command_id,
            policy_flow_id,
            verdict = "None",
            policy_ids = ?Vec::<String>::new(),
            issued_at_ms = now,
            operation = "Revoke",
            "re-evaluated active flow after policy acknowledgement"
        );
        self.queue_flow_command(PolicyWireFrame::FlowCommand {
            wire_version: netqmon_protocol::policy::POLICY_WIRE_VERSION,
            gateway_id: gateway_id.to_owned(),
            boot_id: boot_id.to_owned(),
            controller_epoch: controller_epoch.to_owned(),
            config_revision,
            command_id,
            policy_flow_id: policy_flow_id.to_owned(),
            operation: FlowCommandOperation::Revoke,
            verdict: None,
            policy_ids: Vec::new(),
            expires_at_ms: now.saturating_add(30_000),
            issued_at_ms: now,
        })?;
        Ok(true)
    }

    pub(crate) fn take_flow_command(
        &self,
        session: &AgentSession,
        current_revision: u64,
        current_boot_id: Option<&str>,
    ) -> Option<PolicyWireFrame> {
        let current_boot_id = current_boot_id?;
        let mut gateways = self.inner.gateways.lock().ok()?;
        let state = gateways.get_mut(&session.gateway_id)?;
        if !state
            .session
            .as_ref()
            .is_some_and(|active| active.id == session.id)
            || state.flow_in_flight.len() >= FLOW_COMMAND_IN_FLIGHT_CAPACITY
        {
            return None;
        }
        state.fill_flow_queue();
        let queue_len = state.flow_queue.len();
        for _ in 0..queue_len {
            let key = state.flow_queue.pop_front()?;
            state.flow_queued.remove(&key);
            let Some(frame) = state.flow_pending.remove(&key) else {
                continue;
            };
            if flow_command_revision(&frame) != Some(current_revision) {
                state.flow_pending.insert(key.clone(), frame);
                continue;
            }
            if flow_command_boot(&frame) != Some(current_boot_id) {
                continue;
            }
            state.fill_flow_queue();
            if !state.flow_queue.is_empty() {
                session.flow_notify.notify_one();
            }
            return Some(frame);
        }
        None
    }

    pub(crate) fn mark_flow_command_sent(&self, session: &AgentSession, frame: PolicyWireFrame) {
        let (command_id, boot_id, policy_flow_id, config_revision, issued_at_ms, operation, key) =
            match &frame {
                PolicyWireFrame::FlowCommand {
                    command_id,
                    boot_id,
                    policy_flow_id,
                    config_revision,
                    issued_at_ms,
                    operation,
                    ..
                } => (
                    command_id.clone(),
                    boot_id.clone(),
                    policy_flow_id.clone(),
                    *config_revision,
                    *issued_at_ms,
                    *operation,
                    flow_command_key(boot_id, policy_flow_id),
                ),
                _ => return,
            };
        let Ok(mut gateways) = self.inner.gateways.lock() else {
            return;
        };
        let Some(state) = gateways.get_mut(&session.gateway_id) else {
            return;
        };
        if !state
            .session
            .as_ref()
            .is_some_and(|active| active.id == session.id)
        {
            return;
        }
        let attempts = state
            .flow_attempts
            .entry(command_id.clone())
            .and_modify(|attempts| *attempts = attempts.saturating_add(1))
            .or_insert(1);
        let attempt_number = *attempts;
        let sent_at_ms = now_ms();
        state.flow_in_flight.insert(
            command_id.clone(),
            InFlightFlowCommand {
                key,
                frame,
                sent_at: Instant::now(),
                attempts: attempt_number,
            },
        );
        drop(gateways);
        tracing::debug!(
            target: "netqmon_collector::policy::flow_trace",
            gateway_id = session.gateway_id,
            boot_id = %boot_id,
            command_id = %command_id,
            policy_flow_id = %policy_flow_id,
            config_revision,
            ?operation,
            attempt = attempt_number,
            command_issued_at_ms = issued_at_ms,
            collector_sent_at_ms = sent_at_ms,
            collector_queue_delay_ms = sent_at_ms.saturating_sub(issued_at_ms),
            "sent application FlowCommand to Agent"
        );
    }

    pub(crate) fn requeue_unsent_flow_command(
        &self,
        session: &AgentSession,
        frame: PolicyWireFrame,
    ) {
        let PolicyWireFrame::FlowCommand {
            boot_id,
            policy_flow_id,
            ..
        } = &frame
        else {
            return;
        };
        let Ok(mut gateways) = self.inner.gateways.lock() else {
            return;
        };
        let Some(state) = gateways.get_mut(&session.gateway_id) else {
            return;
        };
        if !state
            .session
            .as_ref()
            .is_some_and(|active| active.id == session.id)
        {
            return;
        }
        let key = flow_command_key(boot_id, policy_flow_id);
        if !state
            .flow_states
            .get(&key)
            .is_some_and(|current| flow_command_id(current) == flow_command_id(&frame))
        {
            return;
        }
        state.flow_pending.insert(key, frame);
        state.fill_flow_queue();
        session.flow_notify.notify_one();
    }

    pub(crate) fn retry_flow_commands(&self, session: &AgentSession) {
        let Ok(mut gateways) = self.inner.gateways.lock() else {
            return;
        };
        let Some(state) = gateways.get_mut(&session.gateway_id) else {
            return;
        };
        if !state
            .session
            .as_ref()
            .is_some_and(|active| active.id == session.id)
        {
            return;
        }
        let ready = state
            .flow_partial_retries
            .iter()
            .filter(|(_, retry)| retry.retry_at <= Instant::now())
            .map(|(key, _)| key.clone())
            .collect::<Vec<_>>();
        for key in ready {
            if let Some(retry) = state.flow_partial_retries.remove(&key) {
                if let Some(frame) = state.flow_states.get(&key).filter(|frame| {
                    flow_command_id(frame) == Some(retry.command_id.as_str())
                        && flow_command_expires_at(frame).is_some_and(|expiry| expiry > now_ms())
                }) {
                    state.flow_pending.insert(key, frame.clone());
                } else {
                    state.flow_attempts.remove(&retry.command_id);
                }
            }
        }
        let due = state
            .flow_in_flight
            .iter()
            .filter(|(_, pending)| {
                pending.sent_at.elapsed() >= FLOW_COMMAND_RETRY_AFTER
                    && pending.attempts < FLOW_COMMAND_MAX_ATTEMPTS
            })
            .map(|(id, _)| id.clone())
            .collect::<Vec<_>>();
        for id in due {
            if let Some(pending) = state.flow_in_flight.remove(&id) {
                if state
                    .flow_states
                    .get(&pending.key)
                    .is_some_and(|current| flow_command_id(current) == Some(id.as_str()))
                {
                    state.flow_pending.insert(pending.key, pending.frame);
                } else {
                    state.flow_attempts.remove(&id);
                }
            }
        }
        let exhausted = state
            .flow_in_flight
            .iter()
            .filter(|(_, pending)| {
                pending.sent_at.elapsed() >= FLOW_COMMAND_RETRY_AFTER
                    && pending.attempts >= FLOW_COMMAND_MAX_ATTEMPTS
            })
            .map(|(id, _)| id.clone())
            .collect::<Vec<_>>();
        for id in exhausted {
            state.flow_in_flight.remove(&id);
            state.flow_attempts.remove(&id);
        }
        state.fill_flow_queue();
        if !state.flow_queue.is_empty() {
            session.flow_notify.notify_one();
        }
    }

    pub(crate) fn acknowledge_flow_command(
        &self,
        session: &AgentSession,
        gateway_id: &str,
        boot_id: &str,
        controller_epoch: &str,
        command_id: &str,
        policy_flow_id: &str,
        config_revision: u64,
        status: FlowAckStatus,
        reason_code: Option<&str>,
    ) -> bool {
        if gateway_id != session.gateway_id || !self.is_active(session) {
            return false;
        }
        let Ok(mut gateways) = self.inner.gateways.lock() else {
            return false;
        };
        let Some(state) = gateways.get_mut(gateway_id) else {
            return false;
        };
        let Some(sent) = state.flow_in_flight.remove(command_id) else {
            return false;
        };
        let expected_key = flow_command_key(boot_id, policy_flow_id);
        let valid = sent.key == expected_key
            && matches!(
                sent.frame,
                PolicyWireFrame::FlowCommand {
                    controller_epoch: ref expected_epoch,
                    config_revision: expected_revision,
                    ..
                } if expected_epoch == controller_epoch && expected_revision == config_revision
            );
        if !valid {
            state.flow_in_flight.insert(command_id.to_owned(), sent);
            return false;
        }
        let ack_now = now_ms();
        state.flow_ack_counters.last_flow_ack_at_ms = Some(ack_now);
        match status {
            FlowAckStatus::Applied => state.flow_ack_counters.ack_applied += 1,
            FlowAckStatus::Partial => state.flow_ack_counters.ack_partial += 1,
            FlowAckStatus::Unsupported => state.flow_ack_counters.ack_unsupported += 1,
            FlowAckStatus::Failed => state.flow_ack_counters.ack_failed += 1,
            FlowAckStatus::Expired => state.flow_ack_counters.ack_expired += 1,
        }
        if reason_code == Some("partial_alias_coverage") {
            state.flow_ack_counters.partial_alias_coverage_count += 1;
        }
        if status != FlowAckStatus::Applied {
            let reason_key = reason_code.unwrap_or(match status {
                FlowAckStatus::Partial => "partial",
                FlowAckStatus::Unsupported => "unsupported",
                FlowAckStatus::Failed => "failed",
                FlowAckStatus::Expired => "expired",
                FlowAckStatus::Applied => "applied",
            });
            if state
                .flow_ack_counters
                .failure_breakdown
                .contains_key(reason_key)
                || state.flow_ack_counters.failure_breakdown.len() < FLOW_FAILURE_BREAKDOWN_CAPACITY
            {
                *state
                    .flow_ack_counters
                    .failure_breakdown
                    .entry(reason_key.to_owned())
                    .or_insert(0) += 1;
            }
        }
        let retry_partial = status == FlowAckStatus::Partial
            && reason_code == Some("partial_alias_coverage")
            && matches!(
                sent.frame,
                PolicyWireFrame::FlowCommand {
                    operation: FlowCommandOperation::Upsert,
                    verdict: Some(netqmon_protocol::policy::FlowVerdict::Shape),
                    ..
                }
            )
            && sent.attempts < FLOW_COMMAND_MAX_ATTEMPTS
            && (state.flow_partial_retries.len() < FLOW_COMMAND_STATE_CAPACITY
                || state.flow_partial_retries.contains_key(&expected_key))
            && state.flow_states.get(&expected_key).is_some_and(|current| {
                flow_command_id(current) == Some(command_id)
                    && flow_command_expires_at(current).is_some_and(|expiry| expiry > now_ms())
            });
        if retry_partial {
            if let Some(previous) = state.flow_partial_retries.insert(
                expected_key.clone(),
                DelayedPartialRetry {
                    command_id: command_id.to_owned(),
                    retry_at: Instant::now() + FLOW_COMMAND_RETRY_AFTER,
                },
            ) && previous.command_id != command_id
            {
                state.flow_attempts.remove(&previous.command_id);
            }
        } else {
            state.flow_attempts.remove(command_id);
        }
        if matches!(
            sent.frame,
            PolicyWireFrame::FlowCommand {
                operation: FlowCommandOperation::Revoke,
                ..
            }
        ) && matches!(
            status,
            FlowAckStatus::Applied | FlowAckStatus::Partial | FlowAckStatus::Expired
        ) && state.flow_states.get(&expected_key).is_some_and(|current| {
            matches!(current, PolicyWireFrame::FlowCommand { command_id: current_id, .. } if current_id == command_id)
        }) {
            state.flow_states.remove(&expected_key);
        }
        state.fill_flow_queue();
        if !state.flow_queue.is_empty() {
            state.flow_notify.notify_one();
        }
        true
    }

    pub(crate) fn flow_enforcement_stats(&self, gateway_id: &str) -> FlowEnforcementStats {
        let now = now_ms();
        let Ok(gateways) = self.inner.gateways.lock() else {
            return FlowEnforcementStats::default();
        };
        let Some(state) = gateways.get(gateway_id) else {
            return FlowEnforcementStats::default();
        };
        let active_enforced_flows = state
            .flow_states
            .values()
            .filter(|frame| {
                matches!(
                    frame,
                    PolicyWireFrame::FlowCommand {
                        operation: FlowCommandOperation::Upsert,
                        expires_at_ms,
                        ..
                    } if *expires_at_ms > now
                )
            })
            .count();
        FlowEnforcementStats {
            active_enforced_flows,
            in_flight_commands: state.flow_in_flight.len(),
            pending_commands: state.flow_pending.len(),
            partial_alias_retries: state.flow_partial_retries.len(),
            ack_applied: state.flow_ack_counters.ack_applied,
            ack_partial: state.flow_ack_counters.ack_partial,
            ack_unsupported: state.flow_ack_counters.ack_unsupported,
            ack_failed: state.flow_ack_counters.ack_failed,
            ack_expired: state.flow_ack_counters.ack_expired,
            partial_alias_coverage_count: state.flow_ack_counters.partial_alias_coverage_count,
            failure_breakdown: state.flow_ack_counters.failure_breakdown.clone(),
            last_flow_ack_at_ms: state.flow_ack_counters.last_flow_ack_at_ms,
        }
    }

    pub(crate) fn notify_flow_commands(&self, session: &AgentSession) {
        session.flow_notify.notify_one();
    }

    pub(crate) fn is_active(&self, session: &AgentSession) -> bool {
        self.inner
            .gateways
            .lock()
            .ok()
            .and_then(|gateways| {
                gateways
                    .get(&session.gateway_id)
                    .and_then(|state| state.session.as_ref())
                    .map(|active| active.id == session.id)
            })
            .unwrap_or(false)
    }

    pub(crate) fn unregister(&self, session: &AgentSession) -> bool {
        let Ok(mut gateways) = self.inner.gateways.lock() else {
            return false;
        };
        let Some(state) = gateways.get_mut(&session.gateway_id) else {
            return false;
        };
        if state
            .session
            .as_ref()
            .is_some_and(|active| active.id == session.id)
        {
            state.session = None;
            true
        } else {
            false
        }
    }
}

fn gateway_state<'a>(
    gateways: &'a mut HashMap<String, GatewayState>,
    gateway_id: &str,
) -> &'a mut GatewayState {
    gateways.entry(gateway_id.to_owned()).or_insert_with(|| {
        let (updates, _) = watch::channel(None);
        GatewayState {
            generation: 0,
            bundle: None,
            updates,
            session: None,
            session_boot_id: None,
            flow_boot_id: None,
            flow_pending: HashMap::new(),
            flow_queue: VecDeque::new(),
            flow_queued: HashSet::new(),
            flow_states: HashMap::new(),
            flow_evaluation_contexts: HashMap::new(),
            flow_in_flight: HashMap::new(),
            flow_attempts: HashMap::new(),
            flow_partial_retries: HashMap::new(),
            flow_notify: Arc::new(Notify::new()),
            flow_capabilities: None,
            flow_ack_counters: FlowAckCounters::default(),
        }
    })
}

fn is_stale_flow_command_boot(state: &GatewayState, boot_id: &str) -> bool {
    state
        .session_boot_id
        .as_deref()
        .is_some_and(|current| current != boot_id)
}

fn is_stale_flow_context(state: &GatewayState, key: &str, boot_id: &str, generation: u64) -> bool {
    state.flow_boot_id.as_deref() != Some(boot_id)
        || state
            .flow_evaluation_contexts
            .get(key)
            .map(|context| context.generation)
            != Some(generation)
}

fn command_is_expired_or_stale(
    frame: &PolicyWireFrame,
    now: i64,
    current_revision: Option<u64>,
) -> bool {
    flow_command_expires_at(frame).is_none_or(|expires| expires <= now)
        || current_revision
            .is_some_and(|current| flow_command_revision(frame).is_none_or(|value| value < current))
}

fn command_is_current(frame: &PolicyWireFrame, current_revision: Option<u64>) -> bool {
    current_revision.is_none_or(|current| flow_command_revision(frame) == Some(current))
}

impl GatewayState {
    fn clear_flow_delivery(&mut self) {
        self.flow_pending.clear();
        self.flow_queue.clear();
        self.flow_queued.clear();
        self.flow_in_flight.clear();
        self.flow_attempts.clear();
        self.flow_partial_retries.clear();
        self.flow_capabilities = None;
    }

    fn clear_flow_commands(&mut self) {
        self.flow_pending.clear();
        self.flow_queue.clear();
        self.flow_queued.clear();
        self.flow_states.clear();
        self.flow_evaluation_contexts.clear();
        self.flow_in_flight.clear();
        self.flow_attempts.clear();
        self.flow_partial_retries.clear();
    }

    fn fill_flow_queue(&mut self) {
        let now = now_ms();
        let revision = self
            .bundle
            .as_ref()
            .and_then(|bundle| bundle.frame.snapshot_identity())
            .map(|identity| identity.2);
        let discarded = self
            .flow_pending
            .values()
            .filter(|frame| command_is_expired_or_stale(frame, now, revision))
            .filter_map(flow_command_id)
            .map(str::to_owned)
            .collect::<Vec<_>>();
        self.flow_pending
            .retain(|_, frame| !command_is_expired_or_stale(frame, now, revision));
        if !discarded.is_empty() {
            let delayed_ids = self
                .flow_partial_retries
                .values()
                .map(|retry| retry.command_id.as_str())
                .collect::<HashSet<_>>();
            for id in discarded {
                if !self.flow_in_flight.contains_key(&id) && !delayed_ids.contains(id.as_str()) {
                    self.flow_attempts.remove(&id);
                }
            }
        }
        self.flow_states
            .retain(|_, frame| flow_command_expires_at(frame).is_some_and(|expires| expires > now));
        self.flow_queue.retain(|key| {
            self.flow_pending
                .get(key)
                .is_some_and(|frame| command_is_current(frame, revision))
        });
        self.flow_queued = self.flow_queue.iter().cloned().collect();
        if self.flow_queue.len() >= FLOW_COMMAND_QUEUE_CAPACITY {
            return;
        }
        let available = FLOW_COMMAND_QUEUE_CAPACITY - self.flow_queue.len();
        let keys = self
            .flow_pending
            .iter()
            .filter(|(key, frame)| {
                !self.flow_queued.contains(*key) && command_is_current(frame, revision)
            })
            .take(available)
            .map(|(key, _)| key.clone())
            .collect::<Vec<_>>();
        for key in keys {
            self.flow_queued.insert(key.clone());
            self.flow_queue.push_back(key);
        }
    }

    fn requeue_flow_states(&mut self, now: i64) {
        self.flow_in_flight.clear();
        self.flow_attempts.clear();
        self.flow_partial_retries.clear();
        for (key, frame) in &self.flow_states {
            if flow_command_expires_at(frame).is_some_and(|expires| expires > now) {
                self.flow_pending.insert(key.clone(), frame.clone());
            }
        }
        self.fill_flow_queue();
        if !self.flow_queue.is_empty() {
            self.flow_notify.notify_one();
        }
    }

    fn revoke_active_flow_states(&mut self, epoch: &str, revision: u64, now: i64) {
        let active = self
            .flow_states
            .iter()
            .filter_map(|(key, frame)| {
                let PolicyWireFrame::FlowCommand {
                    gateway_id,
                    boot_id,
                    policy_flow_id,
                    operation: FlowCommandOperation::Upsert,
                    ..
                } = frame
                else {
                    return None;
                };
                Some((
                    key.clone(),
                    gateway_id.clone(),
                    boot_id.clone(),
                    policy_flow_id.clone(),
                ))
            })
            .collect::<Vec<_>>();
        for (key, gateway_id, boot_id, policy_flow_id) in active {
            let command_id = uuid::Uuid::new_v4().to_string();
            tracing::debug!(
                target: "netqmon_collector::policy::flow_trace",
                gateway_id,
                boot_id,
                config_revision = revision,
                command_id,
                policy_flow_id,
                verdict = "None",
                policy_ids = ?Vec::<String>::new(),
                issued_at_ms = now,
                operation = "Revoke",
                "re-evaluated active flow after policy acknowledgement"
            );
            let frame = PolicyWireFrame::FlowCommand {
                wire_version: netqmon_protocol::policy::POLICY_WIRE_VERSION,
                gateway_id,
                boot_id,
                controller_epoch: epoch.to_owned(),
                config_revision: revision,
                command_id,
                policy_flow_id,
                operation: FlowCommandOperation::Revoke,
                verdict: None,
                policy_ids: Vec::new(),
                expires_at_ms: now.saturating_add(30_000),
                issued_at_ms: now,
            };
            self.flow_states.insert(key.clone(), frame.clone());
            self.flow_pending.insert(key, frame);
        }
        self.flow_queue.clear();
        self.flow_queued.clear();
        self.fill_flow_queue();
        if !self.flow_queue.is_empty() {
            self.flow_notify.notify_one();
        }
    }
}

fn flow_command_for_context(
    bundle: &PublishedBundle,
    context: &FlowEvaluationContext,
    application_block_supported: bool,
    application_limit_supported: bool,
    now: i64,
) -> Option<PolicyWireFrame> {
    let PolicyWireFrame::PolicySnapshot {
        controller_epoch,
        config_revision,
        policies,
        ..
    } = &bundle.frame
    else {
        return None;
    };
    if context.expires_at_ms <= now {
        return None;
    }
    let mut request = context.request.clone();
    request.at_ms = now;
    let evaluated = evaluate_preview(
        &request,
        policies,
        application_block_supported,
        application_limit_supported,
    );
    let (verdict, policy_ids) = super::evaluator::flow_command_decision(&evaluated);
    let verdict = verdict.filter(|_| !policy_ids.is_empty() && policy_ids.len() <= 16)?;
    let ttl_ms = match context.protocol {
        17 => 30_000,
        6 => 120_000,
        _ => return None,
    };
    let expires_at_ms = flow_verdict_expiry(&bundle.frame, &policy_ids, now, ttl_ms)?;
    Some(PolicyWireFrame::FlowCommand {
        wire_version: netqmon_protocol::policy::POLICY_WIRE_VERSION,
        gateway_id: request.gateway_id,
        boot_id: context.boot_id.clone(),
        controller_epoch: controller_epoch.clone(),
        config_revision: *config_revision,
        command_id: uuid::Uuid::new_v4().to_string(),
        policy_flow_id: context.policy_flow_id.clone(),
        operation: FlowCommandOperation::Upsert,
        verdict: Some(verdict),
        policy_ids,
        expires_at_ms,
        issued_at_ms: now,
    })
}

fn flow_command_key(boot_id: &str, policy_flow_id: &str) -> String {
    format!("{boot_id}\0{policy_flow_id}")
}

fn flow_command_id(frame: &PolicyWireFrame) -> Option<&str> {
    match frame {
        PolicyWireFrame::FlowCommand { command_id, .. } => Some(command_id),
        _ => None,
    }
}

fn flow_command_revision(frame: &PolicyWireFrame) -> Option<u64> {
    match frame {
        PolicyWireFrame::FlowCommand {
            config_revision, ..
        } => Some(*config_revision),
        _ => None,
    }
}

fn flow_command_boot(frame: &PolicyWireFrame) -> Option<&str> {
    match frame {
        PolicyWireFrame::FlowCommand { boot_id, .. } => Some(boot_id.as_str()),
        _ => None,
    }
}

fn flow_command_expires_at(frame: &PolicyWireFrame) -> Option<i64> {
    match frame {
        PolicyWireFrame::FlowCommand { expires_at_ms, .. } => Some(*expires_at_ms),
        _ => None,
    }
}

fn flow_command_issued_at(frame: &PolicyWireFrame) -> Option<i64> {
    match frame {
        PolicyWireFrame::FlowCommand { issued_at_ms, .. } => Some(*issued_at_ms),
        _ => None,
    }
}

fn flow_command_lifetime(frame: &PolicyWireFrame) -> Option<i64> {
    match frame {
        PolicyWireFrame::FlowCommand {
            expires_at_ms,
            issued_at_ms,
            ..
        } => Some(expires_at_ms.saturating_sub(*issued_at_ms)),
        _ => None,
    }
}

fn same_flow_decision(left: &PolicyWireFrame, right: &PolicyWireFrame) -> bool {
    matches!(
        (left, right),
        (
            PolicyWireFrame::FlowCommand {
                gateway_id: left_gateway,
                boot_id: left_boot,
                controller_epoch: left_epoch,
                config_revision: left_revision,
                policy_flow_id: left_flow,
                operation: left_operation,
                verdict: left_verdict,
                policy_ids: left_ids,
                ..
            },
            PolicyWireFrame::FlowCommand {
                gateway_id: right_gateway,
                boot_id: right_boot,
                controller_epoch: right_epoch,
                config_revision: right_revision,
                policy_flow_id: right_flow,
                operation: right_operation,
                verdict: right_verdict,
                policy_ids: right_ids,
                ..
            }
        ) if left_gateway == right_gateway
            && left_boot == right_boot
            && left_epoch == right_epoch
            && left_revision == right_revision
            && left_flow == right_flow
            && left_operation == right_operation
            && left_verdict == right_verdict
            && left_ids == right_ids
    )
}

pub(crate) fn schedule_refresh(service: Arc<PolicyService>, hub: PolicyHub, gateway_id: String) {
    tokio::spawn(async move {
        if let Err(error) = hub.refresh_gateway(&service, &gateway_id, true) {
            tracing::error!(gateway_id, error, "could not publish policy snapshot");
        }
    });
}

pub(crate) fn spawn_schedule_refresh(service: Arc<PolicyService>, hub: PolicyHub) {
    tokio::spawn(async move {
        let mut refresh_at = Instant::now() + Duration::from_secs(24 * 60 * 60);
        loop {
            tokio::time::sleep_until(refresh_at).await;
            refresh_at += Duration::from_secs(24 * 60 * 60);
            for gateway_id in hub.connected_gateway_ids() {
                if let Err(error) = hub.refresh_gateway(&service, &gateway_id, true) {
                    tracing::error!(
                        gateway_id,
                        error,
                        "could not refresh policy schedule windows"
                    );
                }
            }
        }
    });
}

pub(crate) async fn run_socket(
    mut socket: WebSocket,
    service: Arc<PolicyService>,
    hub: PolicyHub,
    mut session: AgentSession,
) {
    match service.mark_agent_connected(&session.gateway_id, hub.controller_epoch(), session.id) {
        Ok(SessionWrite::Applied) => {}
        Ok(SessionWrite::Superseded) => {
            tracing::warn!(
                gateway_id = session.gateway_id,
                connection_id = session.id,
                "dropped a policy stream superseded before it started"
            );
            hub.unregister(&session);
            return;
        }
        Err(error) => {
            tracing::error!(
                gateway_id = session.gateway_id,
                ?error,
                "could not mark agent connected"
            );
            hub.unregister(&session);
            return;
        }
    }
    let mut last_activity = Instant::now();
    let mut last_sent: Option<Arc<PublishedBundle>> = None;
    let mut agent_boot_id: Option<String> = None;
    let initial_bundle = { session.updates.borrow_and_update().clone() };
    if let Some(bundle) = initial_bundle {
        if socket
            .send(Message::Text(
                String::from_utf8_lossy(bundle.bytes()).into_owned().into(),
            ))
            .await
            .is_err()
        {
            disconnect_session(&service, &hub, &session);
            return;
        }
        record_bundle_delivery(&service, &hub, &session, &bundle);
        last_sent = Some(bundle);
    }
    hub.notify_flow_commands(&session);
    let mut ping_interval = tokio::time::interval_at(Instant::now() + PING_INTERVAL, PING_INTERVAL);
    ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut flow_retry_interval = tokio::time::interval_at(
        Instant::now() + FLOW_COMMAND_RETRY_AFTER,
        FLOW_COMMAND_RETRY_AFTER,
    );
    flow_retry_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        if !hub.is_active(&session) {
            tracing::warn!(
                gateway_id = session.gateway_id,
                connection_id = session.id,
                "dropping a policy session superseded by a newer connection"
            );
            break;
        }
        tokio::select! {
            changed = session.cancelled.changed() => {
                if changed.is_err() || *session.cancelled.borrow_and_update() {
                    let _ = socket.send(Message::Close(Some(CloseFrame {
                        code: 1001,
                        reason: "replaced by a newer authenticated agent connection".into(),
                    }))).await;
                    break;
                }
            }
            changed = session.updates.changed() => {
                if changed.is_err() {
                    break;
                }
                let next_bundle = { session.updates.borrow_and_update().clone() };
                if let Some(bundle) = next_bundle {
                    if socket.send(Message::Text(String::from_utf8_lossy(bundle.bytes()).into_owned().into())).await.is_err() {
                        break;
                    }
                    record_bundle_delivery(&service, &hub, &session, &bundle);
                    last_sent = Some(bundle);
                    hub.notify_flow_commands(&session);
                }
            }
            _ = session.flow_notify.notified() => {
                let current_revision = last_sent
                    .as_ref()
                    .and_then(|bundle| bundle.frame.snapshot_identity())
                    .map_or(0, |identity| identity.2);
                if let Some(frame) = hub.take_flow_command(
                    &session,
                    current_revision,
                    agent_boot_id.as_deref(),
                ) {
                    match frame.encode() {
                        Ok(bytes) => {
                            if socket.send(Message::Text(String::from_utf8_lossy(&bytes).into_owned().into())).await.is_err() {
                                hub.requeue_unsent_flow_command(&session, frame);
                                break;
                            }
                            hub.mark_flow_command_sent(&session, frame);
                        }
                        Err(error) => tracing::warn!(gateway_id = session.gateway_id, %error, "could not encode flow command"),
                    }
                }
            }
            _ = flow_retry_interval.tick() => {
                hub.refresh_active_flow_commands(&session);
                hub.retry_flow_commands(&session);
            },
            _ = ping_interval.tick() => {
                if socket.send(Message::Ping(Vec::new().into())).await.is_err() {
                    break;
                }
            }
            _ = tokio::time::sleep_until(last_activity + ACTIVITY_TIMEOUT) => {
                tracing::warn!(gateway_id = session.gateway_id, "agent policy stream activity timed out");
                break;
            }
            message = socket.next() => {
                match message {
                    Some(Ok(Message::Ping(payload))) => {
                        if socket.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                        last_activity = Instant::now();
                    }
                    Some(Ok(Message::Pong(_))) => last_activity = Instant::now(),
                    Some(Ok(Message::Text(text))) => {
                        let outcome = handle_agent_frame(
                            text.as_bytes(), &service, &hub, &session, &last_sent,
                            &mut agent_boot_id,
                        );
                        if outcome.keep_open {
                            last_activity = Instant::now();
                            if outcome.resend_snapshot
                                && send_latest_snapshot(
                                    &mut socket, &service, &hub, &session, &mut last_sent,
                                )
                                .await
                                .is_err()
                            {
                                break;
                            }
                        } else {
                            let _ = socket.send(Message::Close(Some(CloseFrame {
                                code: 1008,
                                reason: "invalid policy protocol frame".into(),
                            }))).await;
                            break;
                        }
                    }
                    Some(Ok(Message::Binary(bytes))) => {
                        let outcome = handle_agent_frame(
                            bytes.as_ref(), &service, &hub, &session, &last_sent,
                            &mut agent_boot_id,
                        );
                        if outcome.keep_open {
                            last_activity = Instant::now();
                            if outcome.resend_snapshot
                                && send_latest_snapshot(
                                    &mut socket, &service, &hub, &session, &mut last_sent,
                                )
                                .await
                                .is_err()
                            {
                                break;
                            }
                        } else {
                            let _ = socket.send(Message::Close(Some(CloseFrame {
                                code: 1008,
                                reason: "invalid policy protocol frame".into(),
                            }))).await;
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(error)) => {
                        tracing::debug!(gateway_id = session.gateway_id, %error, "policy stream closed");
                        break;
                    }
                }
            }
        }
    }

    disconnect_session(&service, &hub, &session);
}

async fn send_latest_snapshot(
    socket: &mut WebSocket,
    service: &PolicyService,
    hub: &PolicyHub,
    session: &AgentSession,
    last_sent: &mut Option<Arc<PublishedBundle>>,
) -> Result<(), ()> {
    let Some(bundle) = hub.current_bundle(&session.gateway_id) else {
        return Ok(());
    };
    socket
        .send(Message::Text(
            String::from_utf8_lossy(bundle.bytes()).into_owned().into(),
        ))
        .await
        .map_err(|_| ())?;
    record_bundle_delivery(service, hub, session, &bundle);
    *last_sent = Some(bundle);
    hub.notify_flow_commands(session);
    Ok(())
}

fn record_bundle_delivery(
    service: &PolicyService,
    hub: &PolicyHub,
    session: &AgentSession,
    bundle: &PublishedBundle,
) {
    if !hub.is_active(session) {
        return;
    }
    let Some((gateway_id, _, revision, _, _)) = bundle.frame.snapshot_identity() else {
        return;
    };
    match service.record_delivery(gateway_id, session.identity(), revision, now_ms()) {
        Ok(SessionWrite::Applied) => {}
        Ok(SessionWrite::Superseded) => {
            tracing::warn!(
                gateway_id,
                connection_id = session.id,
                revision,
                "dropped delivery bookkeeping from a superseded policy session"
            );
        }
        Err(error) => {
            tracing::error!(
                gateway_id,
                revision,
                ?error,
                "could not record delivered policy snapshot"
            );
        }
    }
}

fn disconnect_session(service: &PolicyService, hub: &PolicyHub, session: &AgentSession) {
    if hub.unregister(session)
        && let Err(error) =
            service.mark_agent_disconnected(&session.gateway_id, hub.controller_epoch(), session.id)
    {
        tracing::error!(
            gateway_id = session.gateway_id,
            ?error,
            "could not mark agent offline"
        );
    }
}

#[derive(Clone, Copy, Debug)]
struct FrameOutcome {
    keep_open: bool,
    resend_snapshot: bool,
}

impl FrameOutcome {
    const CONTINUE: Self = Self {
        keep_open: true,
        resend_snapshot: false,
    };
    const CLOSE: Self = Self {
        keep_open: false,
        resend_snapshot: false,
    };
    const RESEND: Self = Self {
        keep_open: true,
        resend_snapshot: true,
    };

    const fn stale(resend_snapshot: bool) -> Self {
        Self {
            keep_open: true,
            resend_snapshot,
        }
    }
}

fn handle_agent_frame(
    bytes: &[u8],
    service: &PolicyService,
    hub: &PolicyHub,
    session: &AgentSession,
    last_sent: &Option<Arc<PublishedBundle>>,
    agent_boot_id: &mut Option<String>,
) -> FrameOutcome {
    if bytes.len() > POLICY_MAX_FRAME_BYTES || !hub.is_active(session) {
        return FrameOutcome::CLOSE;
    }
    let Ok(frame) = PolicyWireFrame::decode(bytes) else {
        return FrameOutcome::CLOSE;
    };
    match frame {
        PolicyWireFrame::PolicyHealth {
            gateway_id,
            boot_id,
            last_applied_revision,
            controller_epoch,
            bundle_generation,
            checksum,
            capabilities,
            emergency_disabled,
            reported_at_ms,
            ..
        } if gateway_id == session.gateway_id => {
            let boot_switched = agent_boot_id
                .as_deref()
                .is_some_and(|current| current != boot_id);
            if boot_switched {
                tracing::warn!(
                    gateway_id = session.gateway_id,
                    previous_boot_id = agent_boot_id.as_deref().unwrap_or(""),
                    boot_id,
                    "agent boot changed within an authenticated policy session; resetting flow state"
                );
            }
            match service.record_health(
                &session.gateway_id,
                session.identity(),
                &boot_id,
                hub.controller_epoch(),
                last_applied_revision,
                &capabilities,
                emergency_disabled,
                reported_at_ms,
            ) {
                Ok(SessionWrite::Applied) => {}
                Ok(SessionWrite::Superseded) => {
                    tracing::warn!(
                        gateway_id = session.gateway_id,
                        connection_id = session.id,
                        boot_id,
                        "dropped health from a superseded policy session"
                    );
                    return FrameOutcome::stale(false);
                }
                Err(error) => {
                    tracing::error!(
                        gateway_id = session.gateway_id,
                        boot_id,
                        ?error,
                        "could not record agent health"
                    );
                    return FrameOutcome::CLOSE;
                }
            }
            let _ = hub.latch_agent_boot(session, &boot_id);
            *agent_boot_id = Some(boot_id);
            if boot_switched {
                return FrameOutcome::RESEND;
            }
            if let Some(bundle) = hub.current_bundle(&session.gateway_id)
                && let Some((
                    expected_gateway,
                    expected_epoch,
                    revision,
                    generation,
                    expected_checksum,
                )) = bundle.frame.snapshot_identity()
                && expected_gateway == session.gateway_id
                && last_applied_revision == revision
                && controller_epoch.as_deref() == Some(expected_epoch)
                && bundle_generation == Some(generation)
                && checksum.as_deref() == Some(expected_checksum)
            {
                hub.record_flow_capabilities(session, revision, &capabilities);
            }
            FrameOutcome::CONTINUE
        }
        PolicyWireFrame::PolicyAck {
            gateway_id,
            boot_id,
            controller_epoch,
            config_revision,
            bundle_generation,
            checksum,
            status,
            capabilities,
            results,
            reported_at_ms,
            ..
        } if gateway_id == session.gateway_id => {
            if agent_boot_id.as_deref() != Some(boot_id.as_str()) {
                tracing::warn!(
                    gateway_id = session.gateway_id,
                    current_boot_id = agent_boot_id.as_deref().unwrap_or(""),
                    boot_id,
                    config_revision,
                    "dropped a policy ack from a previous agent boot"
                );
                return FrameOutcome::RESEND;
            }
            let Some(bundle) = last_sent.as_ref() else {
                tracing::warn!(
                    gateway_id = session.gateway_id,
                    boot_id,
                    config_revision,
                    "dropped a policy ack before any snapshot was sent"
                );
                return FrameOutcome::RESEND;
            };
            let Some((
                expected_gateway,
                expected_epoch,
                expected_revision,
                expected_generation,
                expected_checksum,
            )) = bundle.frame.snapshot_identity()
            else {
                return FrameOutcome::CLOSE;
            };
            if expected_gateway != gateway_id
                || expected_epoch != controller_epoch
                || expected_revision != config_revision
                || expected_generation != bundle_generation
                || expected_checksum != checksum
            {
                tracing::warn!(
                    gateway_id = session.gateway_id,
                    boot_id,
                    config_revision,
                    bundle_generation,
                    "dropped a stale or superseded policy ack and will resend the current snapshot"
                );
                return FrameOutcome::RESEND;
            }
            match service.record_ack(
                &session.gateway_id,
                session.identity(),
                &boot_id,
                &controller_epoch,
                config_revision,
                bundle_generation,
                &checksum,
                status,
                &capabilities,
                &results,
                reported_at_ms,
            ) {
                Ok(SessionWrite::Applied) => {
                    hub.record_flow_capabilities(session, config_revision, &capabilities);
                    FrameOutcome::CONTINUE
                }
                Ok(SessionWrite::Superseded) => {
                    tracing::warn!(
                        gateway_id = session.gateway_id,
                        connection_id = session.id,
                        boot_id,
                        config_revision,
                        "dropped a policy ack superseded by a newer session or persisted agent state"
                    );
                    FrameOutcome::CONTINUE
                }
                Err(error) => {
                    tracing::error!(
                        gateway_id = session.gateway_id,
                        boot_id,
                        ?error,
                        "could not record policy ack"
                    );
                    FrameOutcome::CLOSE
                }
            }
        }
        PolicyWireFrame::PolicyMetrics {
            gateway_id,
            boot_id,
            sampled_at_ms,
            metrics,
            ..
        } if gateway_id == session.gateway_id => {
            if agent_boot_id.as_deref() != Some(boot_id.as_str()) {
                tracing::warn!(
                    gateway_id = session.gateway_id,
                    current_boot_id = agent_boot_id.as_deref().unwrap_or(""),
                    boot_id,
                    sampled_at_ms,
                    "dropped policy metrics from a previous agent boot"
                );
                return FrameOutcome::stale(false);
            }
            let recorded = service.record_metrics(
                &gateway_id,
                session.identity(),
                &boot_id,
                sampled_at_ms,
                &metrics,
            );
            if !matches!(recorded, Ok(SessionWrite::Applied)) {
                tracing::warn!(
                    target: "netqmon_collector::policy::push",
                    gateway_id,
                    connection_id = session.id,
                    boot_id,
                    sampled_at_ms,
                    ?recorded,
                    "dropped stale or non-current policy metrics"
                );
            }
            tracing::debug!(
                target: "netqmon_collector::policy::push",
                gateway_id,
                boot_id,
                sampled_at_ms,
                metric_count = metrics.len(),
                recorded = matches!(recorded, Ok(SessionWrite::Applied)),
                "received policy metrics"
            );
            FrameOutcome::CONTINUE
        }
        PolicyWireFrame::FlowAck {
            gateway_id,
            boot_id,
            controller_epoch,
            config_revision,
            command_id,
            policy_flow_id,
            status,
            reason_code,
            alias_count,
            reported_at_ms,
            ..
        } if gateway_id == session.gateway_id => {
            if agent_boot_id.as_deref() != Some(boot_id.as_str()) {
                tracing::warn!(
                    gateway_id = session.gateway_id,
                    current_boot_id = agent_boot_id.as_deref().unwrap_or(""),
                    boot_id,
                    command_id,
                    "dropped a flow ack from a previous agent boot"
                );
                return FrameOutcome::stale(false);
            }
            let collector_received_at_ms = now_ms();
            if !hub.acknowledge_flow_command(
                session,
                &gateway_id,
                &boot_id,
                &controller_epoch,
                &command_id,
                &policy_flow_id,
                config_revision,
                status,
                reason_code.as_deref(),
            ) {
                tracing::warn!(
                    gateway_id = session.gateway_id,
                    boot_id,
                    command_id,
                    policy_flow_id,
                    config_revision,
                    ?status,
                    "dropped a stale or superseded flow ack"
                );
                return FrameOutcome::CONTINUE;
            }
            tracing::debug!(
                gateway_id,
                boot_id,
                command_id,
                policy_flow_id,
                config_revision,
                ?status,
                reason_code = reason_code.as_deref().unwrap_or(""),
                alias_count,
                agent_reported_at_ms = reported_at_ms,
                collector_received_at_ms,
                "agent acknowledged an application flow command"
            );
            FrameOutcome::CONTINUE
        }
        _ => FrameOutcome::CLOSE,
    }
}

pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |value| {
            i64::try_from(value.as_millis()).unwrap_or(i64::MAX)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::PolicyService;
    use netqmon_protocol::policy::POLICY_WIRE_VERSION;

    fn flow_command(hub: &PolicyHub, number: u64, revision: u64, revoke: bool) -> PolicyWireFrame {
        flow_command_for_boot(hub, number, revision, revoke, "boot-test")
    }

    fn flow_command_for_boot(
        hub: &PolicyHub,
        number: u64,
        revision: u64,
        revoke: bool,
        boot_id: &str,
    ) -> PolicyWireFrame {
        PolicyWireFrame::FlowCommand {
            wire_version: POLICY_WIRE_VERSION,
            gateway_id: "gw-test".to_owned(),
            boot_id: boot_id.to_owned(),
            controller_epoch: hub.inner.controller_epoch.clone(),
            config_revision: revision,
            command_id: uuid::Uuid::new_v4().to_string(),
            policy_flow_id: format!("{number:032x}"),
            operation: if revoke {
                FlowCommandOperation::Revoke
            } else {
                FlowCommandOperation::Upsert
            },
            verdict: (!revoke).then_some(netqmon_protocol::policy::FlowVerdict::Shape),
            policy_ids: if revoke {
                Vec::new()
            } else {
                vec!["00000000-0000-4000-8000-000000000001".to_owned()]
            },
            issued_at_ms: now_ms(),
            expires_at_ms: now_ms() + 30_000,
        }
    }

    #[test]
    fn stale_session_capabilities_and_boot_frames_cannot_replace_current_session() {
        let service = PolicyService::open_in_memory().unwrap();
        let hub = PolicyHub::new();
        hub.refresh_gateway(&service, "gw-test", false).unwrap();
        let revision = hub
            .current_bundle("gw-test")
            .unwrap()
            .frame
            .snapshot_identity()
            .unwrap()
            .2;
        let old = hub.replace_session_after_upgrade("gw-test").unwrap();
        let mut capabilities = netqmon_protocol::policy::PolicyCapabilities::unsupported();
        capabilities.application_block = netqmon_protocol::policy::PolicyCapability::Supported;
        assert_eq!(
            hub.latch_agent_boot_result(&old, "boot-test"),
            AgentBootLatch::Changed
        );
        hub.record_flow_capabilities(&old, revision, &capabilities);
        assert_eq!(hub.flow_capabilities("gw-test"), (true, false));

        let current = hub.replace_session_after_upgrade("gw-test").unwrap();
        assert_eq!(hub.flow_capabilities("gw-test"), (false, false));
        assert_eq!(
            hub.latch_agent_boot_result(&old, "boot-stale"),
            AgentBootLatch::StaleSession
        );
        hub.record_flow_capabilities(&old, revision, &capabilities);
        assert_eq!(hub.flow_capabilities("gw-test"), (false, false));

        assert_eq!(
            hub.latch_agent_boot_result(&current, "boot-test"),
            AgentBootLatch::Unchanged
        );
        hub.record_flow_capabilities(&current, revision, &capabilities);
        assert_eq!(hub.flow_capabilities("gw-test"), (true, false));
    }

    #[test]
    fn old_and_future_revisions_cannot_starve_current_flow_commands() {
        let hub = PolicyHub::new();
        let session = hub.replace_session_after_upgrade("gw-test").unwrap();
        for number in 0..128 {
            hub.queue_flow_command(flow_command(&hub, number, 0, true))
                .unwrap();
        }
        let frame = compile_snapshot(
            "gw-test",
            &hub.inner.controller_epoch,
            1,
            now_ms(),
            1,
            Vec::new(),
        )
        .unwrap();
        hub.inner
            .gateways
            .lock()
            .unwrap()
            .get_mut("gw-test")
            .unwrap()
            .bundle = Some(Arc::new(PublishedBundle {
            bytes: Arc::new(frame.encode().unwrap()),
            frame,
        }));
        for number in 128..256 {
            assert_eq!(
                hub.queue_flow_command(flow_command(&hub, number, 2, false)),
                Err("stale_flow_command_snapshot".to_owned())
            );
        }
        let current = flow_command(&hub, 256, 1, false);
        hub.queue_flow_command(current.clone()).unwrap();
        assert_eq!(
            hub.take_flow_command(&session, 1, Some("boot-test")),
            Some(current)
        );
        assert!(
            hub.take_flow_command(&session, 1, Some("boot-test"))
                .is_none()
        );
    }

    #[test]
    fn stale_flow_context_cannot_replace_a_newer_same_revision_decision() {
        let service = PolicyService::open_in_memory().unwrap();
        let hub = PolicyHub::new();
        hub.refresh_gateway(&service, "gw-test", false).unwrap();
        let now = now_ms();
        let request = |application_id: &str| PolicyPreviewRequest {
            gateway_id: "gw-test".to_owned(),
            client_mac: "02:00:00:00:00:01".to_owned(),
            application_id: application_id.to_owned(),
            category_id: "streaming".to_owned(),
            application_confidence: 0.99,
            scope: "internet".to_owned(),
            at_ms: now,
        };
        let flow_id = "00000000000000000000000000000001";
        let old_generation = hub
            .remember_flow_context("gw-test", "boot-test", flow_id, 6, request("old-app"), now)
            .unwrap();
        let new_generation = hub
            .remember_flow_context(
                "gw-test",
                "boot-test",
                flow_id,
                6,
                request("new-app"),
                now + 1,
            )
            .unwrap();
        let session = hub.replace_session_after_upgrade("gw-test").unwrap();
        let old = flow_command(&hub, 1, 0, false);
        hub.queue_flow_command_for_context(old, old_generation)
            .unwrap();
        assert!(
            hub.take_flow_command(&session, 0, Some("boot-test"))
                .is_none()
        );

        let current = flow_command(&hub, 1, 0, false);
        let current_id = flow_command_id(&current).unwrap().to_owned();
        hub.queue_flow_command_for_context(current, new_generation)
            .unwrap();
        let late_old = flow_command(&hub, 1, 0, true);
        hub.queue_flow_command_for_context(late_old, old_generation)
            .unwrap();
        let states = hub.inner.gateways.lock().unwrap();
        let saved = &states["gw-test"].flow_states[&flow_command_key("boot-test", flow_id)];
        assert_eq!(flow_command_id(saved), Some(current_id.as_str()));
    }

    #[test]
    fn flow_command_from_an_old_snapshot_is_rejected_before_queueing() {
        let hub = PolicyHub::new();
        hub.refresh_gateway(&PolicyService::open_in_memory().unwrap(), "gw-test", false)
            .unwrap();
        let next = compile_snapshot(
            "gw-test",
            &hub.inner.controller_epoch,
            2,
            now_ms(),
            1,
            Vec::new(),
        )
        .unwrap();
        hub.inner
            .gateways
            .lock()
            .unwrap()
            .get_mut("gw-test")
            .unwrap()
            .bundle = Some(Arc::new(PublishedBundle {
            bytes: Arc::new(next.encode().unwrap()),
            frame: next,
        }));

        assert_eq!(
            hub.queue_flow_command(flow_command(&hub, 1, 0, false)),
            Err("stale_flow_command_snapshot".to_owned())
        );
        assert!(
            hub.inner.gateways.lock().unwrap()["gw-test"]
                .flow_states
                .is_empty()
        );
    }

    #[test]
    fn retry_and_unsent_commands_cannot_overwrite_a_newer_decision() {
        let hub = PolicyHub::new();
        let session = hub.replace_session_after_upgrade("gw-test").unwrap();
        let old = flow_command(&hub, 1, 0, false);
        hub.queue_flow_command(old.clone()).unwrap();
        let old = hub
            .take_flow_command(&session, 0, Some("boot-test"))
            .unwrap();
        hub.mark_flow_command_sent(&session, old.clone());
        let newer = flow_command(&hub, 1, 0, true);
        hub.queue_flow_command(newer.clone()).unwrap();
        {
            let mut states = hub.inner.gateways.lock().unwrap();
            let state = states.get_mut("gw-test").unwrap();
            for pending in state.flow_in_flight.values_mut() {
                pending.sent_at = Instant::now() - FLOW_COMMAND_RETRY_AFTER;
            }
        }
        hub.retry_flow_commands(&session);
        hub.requeue_unsent_flow_command(&session, old);
        let delivered = hub
            .take_flow_command(&session, 0, Some("boot-test"))
            .unwrap();
        assert_eq!(flow_command_id(&delivered), flow_command_id(&newer));
        let states = hub.inner.gateways.lock().unwrap();
        assert!(states["gw-test"].flow_in_flight.is_empty());
        assert!(states["gw-test"].flow_attempts.is_empty());
    }

    #[test]
    fn partial_shape_ack_retries_later_without_occupying_the_send_window() {
        let hub = PolicyHub::new();
        let session = hub.replace_session_after_upgrade("gw-test").unwrap();
        let frame = flow_command(&hub, 1, 0, false);
        hub.queue_flow_command(frame).unwrap();
        for attempt in 1..=FLOW_COMMAND_MAX_ATTEMPTS {
            let sent = hub
                .take_flow_command(&session, 0, Some("boot-test"))
                .unwrap();
            hub.mark_flow_command_sent(&session, sent.clone());
            let PolicyWireFrame::FlowCommand {
                command_id,
                policy_flow_id,
                ..
            } = &sent
            else {
                unreachable!()
            };
            assert!(hub.acknowledge_flow_command(
                &session,
                "gw-test",
                "boot-test",
                &hub.inner.controller_epoch,
                command_id,
                policy_flow_id,
                0,
                FlowAckStatus::Partial,
                Some("partial_alias_coverage")
            ));
            assert!(
                hub.take_flow_command(&session, 0, Some("boot-test"))
                    .is_none()
            );
            let mut states = hub.inner.gateways.lock().unwrap();
            let state = states.get_mut("gw-test").unwrap();
            assert!(state.flow_in_flight.is_empty());
            if attempt < FLOW_COMMAND_MAX_ATTEMPTS {
                state
                    .flow_partial_retries
                    .get_mut(&flow_command_key("boot-test", policy_flow_id))
                    .unwrap()
                    .retry_at = Instant::now();
            } else {
                assert!(state.flow_partial_retries.is_empty());
                assert!(state.flow_attempts.is_empty());
            }
            drop(states);
            hub.retry_flow_commands(&session);
        }
        assert!(
            hub.take_flow_command(&session, 0, Some("boot-test"))
                .is_none()
        );
    }

    #[test]
    fn delayed_partial_retry_cannot_restore_a_superseded_policy() {
        let hub = PolicyHub::new();
        let session = hub.replace_session_after_upgrade("gw-test").unwrap();
        hub.queue_flow_command(flow_command(&hub, 1, 0, false))
            .unwrap();
        let sent = hub
            .take_flow_command(&session, 0, Some("boot-test"))
            .unwrap();
        hub.mark_flow_command_sent(&session, sent.clone());
        let PolicyWireFrame::FlowCommand {
            command_id,
            policy_flow_id,
            ..
        } = &sent
        else {
            unreachable!()
        };
        assert!(hub.acknowledge_flow_command(
            &session,
            "gw-test",
            "boot-test",
            &hub.inner.controller_epoch,
            command_id,
            policy_flow_id,
            0,
            FlowAckStatus::Partial,
            Some("partial_alias_coverage")
        ));
        let newer = flow_command(&hub, 1, 0, true);
        hub.queue_flow_command(newer.clone()).unwrap();
        assert!(
            hub.inner.gateways.lock().unwrap()["gw-test"]
                .flow_partial_retries
                .is_empty()
        );
        hub.retry_flow_commands(&session);
        let delivered = hub
            .take_flow_command(&session, 0, Some("boot-test"))
            .unwrap();
        assert_eq!(flow_command_id(&delivered), flow_command_id(&newer));
        assert!(
            hub.take_flow_command(&session, 0, Some("boot-test"))
                .is_none()
        );
    }

    #[test]
    fn only_partial_shape_alias_coverage_is_retried() {
        let hub = PolicyHub::new();
        let session = hub.replace_session_after_upgrade("gw-test").unwrap();
        for (number, reason, revoke) in [
            (1, "proxy_return_path_unresolved", false),
            (2, "partial_alias_coverage", true),
        ] {
            hub.queue_flow_command(flow_command(&hub, number, 0, revoke))
                .unwrap();
            let sent = hub
                .take_flow_command(&session, 0, Some("boot-test"))
                .unwrap();
            hub.mark_flow_command_sent(&session, sent.clone());
            let PolicyWireFrame::FlowCommand {
                command_id,
                policy_flow_id,
                ..
            } = &sent
            else {
                unreachable!()
            };
            assert!(hub.acknowledge_flow_command(
                &session,
                "gw-test",
                "boot-test",
                &hub.inner.controller_epoch,
                command_id,
                policy_flow_id,
                0,
                FlowAckStatus::Partial,
                Some(reason)
            ));
        }
        let states = hub.inner.gateways.lock().unwrap();
        assert!(states["gw-test"].flow_partial_retries.is_empty());
        assert!(states["gw-test"].flow_attempts.is_empty());
    }

    #[test]
    fn delayed_partial_retry_does_not_requeue_expired_commands() {
        let hub = PolicyHub::new();
        let session = hub.replace_session_after_upgrade("gw-test").unwrap();
        let frame = flow_command(&hub, 1, 0, false);
        hub.queue_flow_command(frame).unwrap();
        let sent = hub
            .take_flow_command(&session, 0, Some("boot-test"))
            .unwrap();
        hub.mark_flow_command_sent(&session, sent.clone());
        let PolicyWireFrame::FlowCommand {
            command_id,
            policy_flow_id,
            ..
        } = &sent
        else {
            unreachable!()
        };
        assert!(hub.acknowledge_flow_command(
            &session,
            "gw-test",
            "boot-test",
            &hub.inner.controller_epoch,
            command_id,
            policy_flow_id,
            0,
            FlowAckStatus::Partial,
            Some("partial_alias_coverage")
        ));
        let key = flow_command_key("boot-test", policy_flow_id);
        let mut states = hub.inner.gateways.lock().unwrap();
        let state = states.get_mut("gw-test").unwrap();
        state.flow_partial_retries.get_mut(&key).unwrap().retry_at = Instant::now();
        if let PolicyWireFrame::FlowCommand { expires_at_ms, .. } =
            state.flow_states.get_mut(&key).unwrap()
        {
            *expires_at_ms = now_ms() - 1;
        } else {
            unreachable!()
        }
        drop(states);
        hub.retry_flow_commands(&session);
        assert!(
            hub.take_flow_command(&session, 0, Some("boot-test"))
                .is_none()
        );
        let states = hub.inner.gateways.lock().unwrap();
        assert!(states["gw-test"].flow_partial_retries.is_empty());
        assert!(states["gw-test"].flow_attempts.is_empty());
    }

    #[test]
    fn expired_retry_waiting_for_send_releases_attempt_tracking() {
        let hub = PolicyHub::new();
        let session = hub.replace_session_after_upgrade("gw-test").unwrap();
        hub.queue_flow_command(flow_command(&hub, 1, 0, false))
            .unwrap();
        let sent = hub
            .take_flow_command(&session, 0, Some("boot-test"))
            .unwrap();
        hub.mark_flow_command_sent(&session, sent.clone());
        let PolicyWireFrame::FlowCommand {
            command_id,
            policy_flow_id,
            ..
        } = &sent
        else {
            unreachable!()
        };
        assert!(hub.acknowledge_flow_command(
            &session,
            "gw-test",
            "boot-test",
            &hub.inner.controller_epoch,
            command_id,
            policy_flow_id,
            0,
            FlowAckStatus::Partial,
            Some("partial_alias_coverage")
        ));
        let key = flow_command_key("boot-test", policy_flow_id);
        {
            let mut states = hub.inner.gateways.lock().unwrap();
            states
                .get_mut("gw-test")
                .unwrap()
                .flow_partial_retries
                .get_mut(&key)
                .unwrap()
                .retry_at = Instant::now();
        }
        hub.retry_flow_commands(&session);
        let mut states = hub.inner.gateways.lock().unwrap();
        let state = states.get_mut("gw-test").unwrap();
        if let PolicyWireFrame::FlowCommand { expires_at_ms, .. } =
            state.flow_pending.get_mut(&key).unwrap()
        {
            *expires_at_ms = now_ms() - 1;
        } else {
            unreachable!()
        }
        state.fill_flow_queue();
        assert!(state.flow_pending.is_empty());
        assert!(state.flow_attempts.is_empty());
    }

    #[test]
    fn acknowledgement_reopens_a_full_window_and_keeps_a_newer_decision() {
        use futures_util::FutureExt as _;
        let hub = PolicyHub::new();
        let session = hub.replace_session_after_upgrade("gw-test").unwrap();
        for number in 0..=FLOW_COMMAND_IN_FLIGHT_CAPACITY as u64 {
            hub.queue_flow_command(flow_command(&hub, number, 0, true))
                .unwrap();
        }
        let mut sent = Vec::new();
        for _ in 0..FLOW_COMMAND_IN_FLIGHT_CAPACITY {
            let frame = hub
                .take_flow_command(&session, 0, Some("boot-test"))
                .unwrap();
            hub.mark_flow_command_sent(&session, frame.clone());
            sent.push(frame);
        }
        assert!(
            hub.take_flow_command(&session, 0, Some("boot-test"))
                .is_none()
        );
        let _ = session.flow_notify.notified().now_or_never();
        let PolicyWireFrame::FlowCommand {
            command_id,
            policy_flow_id,
            ..
        } = &sent[0]
        else {
            unreachable!()
        };
        let number = u64::from_str_radix(policy_flow_id, 16).unwrap();
        let newer = flow_command(&hub, number, 0, false);
        hub.queue_flow_command(newer.clone()).unwrap();
        let _ = session.flow_notify.notified().now_or_never();
        assert!(hub.acknowledge_flow_command(
            &session,
            "gw-test",
            "boot-test",
            &hub.inner.controller_epoch,
            command_id,
            policy_flow_id,
            0,
            FlowAckStatus::Applied,
            None,
        ));
        assert!(session.flow_notify.notified().now_or_never().is_some());
        let states = hub.inner.gateways.lock().unwrap();
        let current =
            &states["gw-test"].flow_states[&flow_command_key("boot-test", policy_flow_id)];
        assert_eq!(flow_command_id(current), flow_command_id(&newer));
    }

    #[test]
    fn degraded_block_capability_allows_exact_commands_only_at_the_current_revision() {
        use netqmon_protocol::policy::{PolicyCapabilities, PolicyCapability};
        let service = PolicyService::open_in_memory().unwrap();
        let hub = PolicyHub::new();
        hub.refresh_gateway(&service, "gw-test", false).unwrap();
        let mut capabilities = PolicyCapabilities::unsupported();
        capabilities.application_block = PolicyCapability::Degraded;
        let session = hub.replace_session_after_upgrade("gw-test").unwrap();
        hub.record_flow_capabilities(&session, 0, &capabilities);
        assert_eq!(hub.flow_capabilities("gw-test"), (true, false));
        hub.record_flow_capabilities(&session, 1, &capabilities);
        assert_eq!(hub.flow_capabilities("gw-test"), (true, false));
        capabilities.application_block = PolicyCapability::Unsupported;
        hub.record_flow_capabilities(&session, 0, &capabilities);
        assert_eq!(hub.flow_capabilities("gw-test"), (false, false));
    }

    #[test]
    fn hub_replays_the_same_bundle_then_coalesces_to_the_latest_snapshot() {
        let service = PolicyService::open_in_memory().unwrap();
        let hub = PolicyHub::new();
        let first = hub.refresh_gateway(&service, "gw-test", false).unwrap();
        let same = hub.refresh_gateway(&service, "gw-test", false).unwrap();
        assert!(Arc::ptr_eq(&first, &same));
        assert_eq!(first.bytes(), same.bytes());
        let session = hub.replace_session_after_upgrade("gw-test").unwrap();
        assert_eq!(
            session.updates.borrow().as_ref().unwrap().bytes(),
            first.bytes()
        );
        assert!(hub.is_active(&session));
        assert!(hub.unregister(&session));
    }

    #[test]
    fn exhausted_session_ids_preserve_the_active_socket() {
        let hub = PolicyHub::new();
        let active = hub.replace_session_after_upgrade("gw-test").unwrap();
        hub.inner.next_session_id.store(u64::MAX, Ordering::Relaxed);
        for _ in 0..2 {
            assert!(hub.replace_session_after_upgrade("gw-test").is_err());
            assert!(hub.is_active(&active));
        }
    }

    #[test]
    fn concurrent_upgrades_leave_the_latest_connection_active() {
        let hub = PolicyHub::new();
        let start = std::sync::Barrier::new(2);
        let connect = || {
            start.wait();
            hub.replace_session_after_upgrade("gw-test").unwrap()
        };
        let (first, second) = std::thread::scope(|scope| {
            let peer = scope.spawn(connect);
            (connect(), peer.join().unwrap())
        });
        let (old, current) = if first.id < second.id {
            (first, second)
        } else {
            (second, first)
        };
        assert!(*old.cancelled.borrow());
        assert!(!hub.unregister(&old));
        assert!(hub.is_active(&current));
    }

    #[test]
    fn new_authenticated_session_invalidates_the_previous_connection() {
        let hub = PolicyHub::new();
        let old = hub.replace_session_after_upgrade("gw-test").unwrap();
        let current = hub.replace_session_after_upgrade("gw-test").unwrap();
        assert!(!hub.is_active(&old));
        assert!(hub.is_active(&current));
        assert!(*old.cancelled.borrow());
    }

    #[test]
    fn old_boot_flow_commands_are_not_delivered_to_the_current_session() {
        let hub = PolicyHub::new();
        hub.refresh_gateway(&PolicyService::open_in_memory().unwrap(), "gw-test", false)
            .unwrap();
        let session = hub.replace_session_after_upgrade("gw-test").unwrap();
        hub.latch_agent_boot(&session, "boot-new");

        let old = flow_command_for_boot(&hub, 1, 0, false, "boot-old");
        hub.queue_flow_command(old).unwrap();
        assert!(
            hub.take_flow_command(&session, 0, Some("boot-new"))
                .is_none()
        );

        let current = flow_command_for_boot(&hub, 2, 0, false, "boot-new");
        hub.queue_flow_command(current.clone()).unwrap();
        let delivered = hub
            .take_flow_command(&session, 0, Some("boot-new"))
            .unwrap();
        assert_eq!(flow_command_id(&delivered), flow_command_id(&current));
    }

    #[test]
    fn boot_switch_clears_old_flow_state_and_capabilities() {
        use netqmon_protocol::policy::{PolicyCapabilities, PolicyCapability};

        let service = PolicyService::open_in_memory().unwrap();
        let hub = PolicyHub::new();
        hub.refresh_gateway(&service, "gw-test", false).unwrap();
        let session = hub.replace_session_after_upgrade("gw-test").unwrap();
        hub.latch_agent_boot(&session, "boot-old");
        let capabilities = PolicyCapabilities {
            application_block: PolicyCapability::Degraded,
            ..PolicyCapabilities::unsupported()
        };
        hub.record_flow_capabilities(&session, 0, &capabilities);
        assert_eq!(hub.flow_capabilities("gw-test"), (true, false));

        let old = flow_command_for_boot(&hub, 1, 0, false, "boot-old");
        hub.queue_flow_command(old).unwrap();
        assert!(
            hub.take_flow_command(&session, 0, Some("boot-old"))
                .is_some()
        );

        assert!(hub.latch_agent_boot(&session, "boot-new"));
        assert_eq!(hub.flow_capabilities("gw-test"), (false, false));
        assert!(
            hub.take_flow_command(&session, 0, Some("boot-new"))
                .is_none()
        );
        let gateways = hub.inner.gateways.lock().unwrap();
        let state = &gateways["gw-test"];
        assert!(state.flow_pending.is_empty());
        assert!(state.flow_queue.is_empty());
        assert!(state.flow_states.is_empty());
        assert!(state.flow_evaluation_contexts.is_empty());
        assert_eq!(state.session_boot_id.as_deref(), Some("boot-new"));
    }

    fn health_frame(boot_id: &str, last_applied_revision: u64) -> PolicyWireFrame {
        PolicyWireFrame::PolicyHealth {
            wire_version: POLICY_WIRE_VERSION,
            gateway_id: "gw-test".to_owned(),
            boot_id: boot_id.to_owned(),
            last_applied_revision,
            controller_epoch: None,
            bundle_generation: None,
            checksum: None,
            capabilities: netqmon_protocol::policy::PolicyCapabilities::unsupported(),
            reported_at_ms: now_ms(),
            emergency_disabled: false,
        }
    }

    fn connect_session(service: &PolicyService, hub: &PolicyHub) -> AgentSession {
        let session = hub.replace_session_after_upgrade("gw-test").unwrap();
        assert_eq!(
            service
                .mark_agent_connected(&session.gateway_id, hub.controller_epoch(), session.id)
                .unwrap(),
            SessionWrite::Applied
        );
        session
    }

    #[test]
    fn health_boot_switch_resets_flow_state_and_requests_a_snapshot_resend() {
        let service = PolicyService::open_in_memory().unwrap();
        let hub = PolicyHub::new();
        let bundle = hub.refresh_gateway(&service, "gw-test", false).unwrap();
        let session = connect_session(&service, &hub);
        hub.latch_agent_boot(&session, "boot-old");
        let mut agent_boot_id = Some("boot-old".to_owned());

        let outcome = handle_agent_frame(
            &health_frame("boot-new", 0).encode().unwrap(),
            &service,
            &hub,
            &session,
            &Some(Arc::clone(&bundle)),
            &mut agent_boot_id,
        );

        assert!(outcome.keep_open);
        assert!(outcome.resend_snapshot);
        assert_eq!(agent_boot_id.as_deref(), Some("boot-new"));
        let gateways = hub.inner.gateways.lock().unwrap();
        let state = &gateways["gw-test"];
        assert_eq!(state.session_boot_id.as_deref(), Some("boot-new"));
        assert!(state.flow_pending.is_empty());
        assert!(state.flow_states.is_empty());
        assert!(state.flow_capabilities.is_none());
    }

    #[test]
    fn stale_old_boot_ack_flow_ack_and_metrics_keep_the_session_open() {
        let service = PolicyService::open_in_memory().unwrap();
        let hub = PolicyHub::new();
        let bundle = hub.refresh_gateway(&service, "gw-test", false).unwrap();
        let session = connect_session(&service, &hub);
        hub.latch_agent_boot(&session, "boot-current");
        let mut agent_boot_id = Some("boot-current".to_owned());
        let (gateway_id, epoch, revision, generation, checksum) =
            bundle.frame.snapshot_identity().unwrap();

        let outcome = handle_agent_frame(
            &health_frame("boot-current", revision).encode().unwrap(),
            &service,
            &hub,
            &session,
            &Some(Arc::clone(&bundle)),
            &mut agent_boot_id,
        );
        assert!(outcome.keep_open);
        assert!(!outcome.resend_snapshot);

        let ack = PolicyWireFrame::PolicyAck {
            wire_version: POLICY_WIRE_VERSION,
            gateway_id: gateway_id.to_owned(),
            boot_id: "boot-old".to_owned(),
            controller_epoch: epoch.to_owned(),
            config_revision: revision,
            bundle_generation: generation,
            checksum: checksum.to_owned(),
            status: netqmon_protocol::policy::PolicyAckStatus::Applied,
            capabilities: netqmon_protocol::policy::PolicyCapabilities::unsupported(),
            results: Vec::new(),
            reported_at_ms: now_ms(),
        };
        let outcome = handle_agent_frame(
            &ack.encode().unwrap(),
            &service,
            &hub,
            &session,
            &Some(Arc::clone(&bundle)),
            &mut agent_boot_id,
        );
        assert!(outcome.keep_open);

        let flow_ack = PolicyWireFrame::FlowAck {
            wire_version: POLICY_WIRE_VERSION,
            gateway_id: gateway_id.to_owned(),
            boot_id: "boot-old".to_owned(),
            controller_epoch: epoch.to_owned(),
            config_revision: revision,
            command_id: uuid::Uuid::new_v4().to_string(),
            policy_flow_id: "00000000000000000000000000000001".to_owned(),
            status: FlowAckStatus::Applied,
            reason_code: None,
            alias_count: 0,
            reported_at_ms: now_ms(),
        };
        let outcome = handle_agent_frame(
            &flow_ack.encode().unwrap(),
            &service,
            &hub,
            &session,
            &Some(Arc::clone(&bundle)),
            &mut agent_boot_id,
        );
        assert!(outcome.keep_open);

        let metrics = PolicyWireFrame::PolicyMetrics {
            wire_version: POLICY_WIRE_VERSION,
            gateway_id: gateway_id.to_owned(),
            boot_id: "boot-old".to_owned(),
            sampled_at_ms: now_ms(),
            metrics: Vec::new(),
        };
        let outcome = handle_agent_frame(
            &metrics.encode().unwrap(),
            &service,
            &hub,
            &session,
            &Some(bundle),
            &mut agent_boot_id,
        );
        assert!(outcome.keep_open);

        assert!(hub.is_active(&session));
        assert_eq!(agent_boot_id.as_deref(), Some("boot-current"));
        assert_eq!(
            service
                .deployment("gw-test")
                .unwrap()
                .agent_boot_id
                .as_deref(),
            Some("boot-current")
        );
    }

    #[test]
    fn revision_rollback_ack_is_dropped_without_closing_the_connection() {
        let service = PolicyService::open_in_memory().unwrap();
        let hub = PolicyHub::new();
        let bundle = hub.refresh_gateway(&service, "gw-test", false).unwrap();
        let session = connect_session(&service, &hub);
        let epoch = hub.controller_epoch();
        service
            .record_health(
                "gw-test",
                session.identity(),
                "boot-current",
                epoch,
                5,
                &netqmon_protocol::policy::PolicyCapabilities::unsupported(),
                false,
                now_ms(),
            )
            .unwrap();
        hub.latch_agent_boot(&session, "boot-current");
        let mut agent_boot_id = Some("boot-current".to_owned());
        let (gateway_id, _, revision, generation, checksum) =
            bundle.frame.snapshot_identity().unwrap();
        let ack = PolicyWireFrame::PolicyAck {
            wire_version: POLICY_WIRE_VERSION,
            gateway_id: gateway_id.to_owned(),
            boot_id: "boot-current".to_owned(),
            controller_epoch: epoch.to_owned(),
            config_revision: revision,
            bundle_generation: generation,
            checksum: checksum.to_owned(),
            status: netqmon_protocol::policy::PolicyAckStatus::Applied,
            capabilities: netqmon_protocol::policy::PolicyCapabilities::unsupported(),
            results: Vec::new(),
            reported_at_ms: now_ms(),
        };

        let outcome = handle_agent_frame(
            &ack.encode().unwrap(),
            &service,
            &hub,
            &session,
            &Some(bundle),
            &mut agent_boot_id,
        );

        assert!(outcome.keep_open);
        assert!(!outcome.resend_snapshot);
        let deployment = service.deployment("gw-test").unwrap();
        assert!(deployment.agent_connected);
        assert_eq!(deployment.applied_revision, 0);
        assert_eq!(service.agent_applied_revision("gw-test").unwrap(), 5);
    }

    #[test]
    fn repeated_boot_switches_reset_session_state_and_request_a_snapshot_resend() {
        use netqmon_protocol::policy::{PolicyCapabilities, PolicyCapability};

        let service = PolicyService::open_in_memory().unwrap();
        let hub = PolicyHub::new();
        let bundle = hub.refresh_gateway(&service, "gw-test", false).unwrap();
        let session = connect_session(&service, &hub);
        hub.latch_agent_boot(&session, "boot-a");
        let revision = bundle.frame.snapshot_identity().unwrap().2;
        let capabilities = PolicyCapabilities {
            application_block: PolicyCapability::Supported,
            application_limit: PolicyCapability::Supported,
            ..PolicyCapabilities::unsupported()
        };
        hub.record_flow_capabilities(&session, revision, &capabilities);
        assert_eq!(hub.flow_capabilities("gw-test"), (true, true));
        hub.queue_flow_command(flow_command_for_boot(&hub, 1, revision, false, "boot-a"))
            .unwrap();
        assert!(
            hub.take_flow_command(&session, revision, Some("boot-a"))
                .is_some()
        );

        let mut agent_boot_id = Some("boot-a".to_owned());
        for (previous, next) in [("boot-a", "boot-b"), ("boot-b", "boot-c")] {
            let outcome = handle_agent_frame(
                &health_frame(next, revision).encode().unwrap(),
                &service,
                &hub,
                &session,
                &Some(Arc::clone(&bundle)),
                &mut agent_boot_id,
            );
            assert!(outcome.keep_open, "boot switch to {next} closed the stream");
            assert!(
                outcome.resend_snapshot,
                "boot switch to {next} did not request a snapshot resend"
            );
            assert_eq!(agent_boot_id.as_deref(), Some(next));
            assert_eq!(hub.flow_capabilities("gw-test"), (false, false));
            assert!(
                hub.take_flow_command(&session, revision, Some(next))
                    .is_none()
            );

            hub.queue_flow_command(flow_command_for_boot(&hub, 2, revision, false, previous))
                .unwrap();
            assert!(
                hub.take_flow_command(&session, revision, Some(next))
                    .is_none()
            );
        }

        let gateways = hub.inner.gateways.lock().unwrap();
        let state = &gateways["gw-test"];
        assert_eq!(state.session_boot_id.as_deref(), Some("boot-c"));
        assert!(state.flow_pending.is_empty());
        assert!(state.flow_queue.is_empty());
        assert!(state.flow_states.is_empty());
        assert!(state.flow_capabilities.is_none());
    }

    #[test]
    fn a_replacement_session_receives_the_latest_snapshot_without_a_collector_restart() {
        let service = PolicyService::open_in_memory().unwrap();
        let hub = PolicyHub::new();
        let old = connect_session(&service, &hub);
        let latest = hub.refresh_gateway(&service, "gw-test", true).unwrap();

        let current = connect_session(&service, &hub);
        assert!(!hub.is_active(&old));
        assert!(hub.is_active(&current));
        assert_eq!(
            current.updates.borrow().as_ref().unwrap().bytes(),
            latest.bytes()
        );
        assert!(service.deployment("gw-test").unwrap().agent_connected);
    }

    #[test]
    fn a_superseded_socket_is_dropped_without_touching_the_new_session() {
        let service = PolicyService::open_in_memory().unwrap();
        let hub = PolicyHub::new();
        let old = connect_session(&service, &hub);
        let current = connect_session(&service, &hub);
        let mut agent_boot_id = Some("boot-old".to_owned());

        let outcome = handle_agent_frame(
            &health_frame("boot-old", 0).encode().unwrap(),
            &service,
            &hub,
            &old,
            &None,
            &mut agent_boot_id,
        );
        assert!(!outcome.keep_open);
        assert!(hub.is_active(&current));
        assert!(!hub.is_active(&old));

        disconnect_session(&service, &hub, &old);
        let deployment = service.deployment("gw-test").unwrap();
        assert!(deployment.agent_connected);
        assert_eq!(deployment.agent_boot_id, None);
    }
}
