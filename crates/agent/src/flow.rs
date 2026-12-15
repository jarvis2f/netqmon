use std::collections::HashMap;
use std::fmt;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use sha2::{Digest as _, Sha256};

use crate::lifecycle::{FlowLifecycleEvent, FlowState, tcp_close_evidence};

pub const FLOW_KEY_SIZE: usize = 44;
pub const FLOW_VALUE_SIZE: usize = 40;

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct FlowKey {
    pub ip_version: u8,
    pub protocol: u8,
    pub direction: u8,
    /// TC hook: 1 for ingress, 2 for egress. The kernel ABI reserves byte 3.
    pub hook: u8,
    pub ifindex: u32,
    pub source_address: [u8; 16],
    pub destination_address: [u8; 16],
    pub source_port: u16,
    pub destination_port: u16,
}

impl FlowKey {
    /// Serialize the exact BPF `flow_key` ABI used by the verdict map.
    #[must_use]
    pub fn bpf_key_bytes(&self) -> [u8; FLOW_KEY_SIZE] {
        let mut bytes = [0; FLOW_KEY_SIZE];
        bytes[0] = self.ip_version;
        bytes[1] = self.protocol;
        bytes[2] = self.direction;
        bytes[3] = self.hook;
        bytes[4..8].copy_from_slice(&self.ifindex.to_ne_bytes());
        bytes[8..24].copy_from_slice(&self.source_address);
        bytes[24..40].copy_from_slice(&self.destination_address);
        bytes[40..42].copy_from_slice(&self.source_port.to_be_bytes());
        bytes[42..44].copy_from_slice(&self.destination_port.to_be_bytes());
        bytes
    }

    pub fn addresses(&self) -> Option<(IpAddr, IpAddr)> {
        match self.ip_version {
            4 => Some((
                IpAddr::V4(Ipv4Addr::new(
                    self.source_address[0],
                    self.source_address[1],
                    self.source_address[2],
                    self.source_address[3],
                )),
                IpAddr::V4(Ipv4Addr::new(
                    self.destination_address[0],
                    self.destination_address[1],
                    self.destination_address[2],
                    self.destination_address[3],
                )),
            )),
            6 => Some((
                IpAddr::V6(Ipv6Addr::from(self.source_address)),
                IpAddr::V6(Ipv6Addr::from(self.destination_address)),
            )),
            _ => None,
        }
    }
}

impl TryFrom<&[u8]> for FlowKey {
    type Error = FlowDecodeError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        if bytes.len() != FLOW_KEY_SIZE {
            return Err(FlowDecodeError::KeySize(bytes.len()));
        }
        let mut source_address = [0; 16];
        source_address.copy_from_slice(&bytes[8..24]);
        let mut destination_address = [0; 16];
        destination_address.copy_from_slice(&bytes[24..40]);
        Ok(Self {
            ip_version: bytes[0],
            protocol: bytes[1],
            direction: bytes[2],
            hook: bytes[3],
            ifindex: u32::from_ne_bytes(bytes[4..8].try_into().expect("fixed slice")),
            source_address,
            destination_address,
            source_port: u16::from_be_bytes(bytes[40..42].try_into().expect("fixed slice")),
            destination_port: u16::from_be_bytes(bytes[42..44].try_into().expect("fixed slice")),
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlowCounters {
    pub packets: u64,
    pub bytes: u64,
    pub first_seen_ns: u64,
    pub last_seen_ns: u64,
    pub tcp_flags: u64,
}

impl TryFrom<&[u8]> for FlowCounters {
    type Error = FlowDecodeError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        if bytes.len() != FLOW_VALUE_SIZE {
            return Err(FlowDecodeError::ValueSize(bytes.len()));
        }
        Ok(Self {
            packets: native_u64(bytes, 0),
            bytes: native_u64(bytes, 8),
            first_seen_ns: native_u64(bytes, 16),
            last_seen_ns: native_u64(bytes, 24),
            tcp_flags: native_u64(bytes, 32),
        })
    }
}

fn native_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_ne_bytes(
        bytes[offset..offset + size_of::<u64>()]
            .try_into()
            .expect("fixed slice"),
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowDelta {
    pub key: FlowKey,
    pub policy_flow_id: Option<String>,
    pub packets: u64,
    pub bytes: u64,
    pub counters: FlowCounters,
}

#[derive(Clone, Debug)]
struct FlowRuntimeState {
    counters: FlowCounters,
    last_activity: Duration,
    lifecycle_state: FlowState,
    /// FIN or RST evidence already reported for this flow lifetime, so a
    /// retransmitted close or the later idle expiry cannot emit End twice.
    ///
    /// The kernel accumulates `tcp_flags` for the whole map entry, so a tuple
    /// reused before that entry expires is not distinguishable from
    /// post-close traffic. Accounting continues; a fresh `first_seen_ns`
    /// starts a new lifetime and clears this marker.
    ended: bool,
    cached_policy_flow_id: Option<(u64, String)>,
}

impl FlowRuntimeState {
    fn policy_id(&mut self, boot_id: &str, key: &FlowKey, first_seen_ns: u64) -> String {
        if let Some((cached_ns, ref id)) = self.cached_policy_flow_id
            && cached_ns == first_seen_ns
        {
            return id.clone();
        }
        let id = policy_flow_id(boot_id, key, first_seen_ns);
        self.cached_policy_flow_id = Some((first_seen_ns, id.clone()));
        id
    }
}

#[derive(Debug)]
pub struct FlowRuntime {
    flows: HashMap<FlowKey, FlowRuntimeState>,
    boot_id: String,
    tcp_idle_timeout: Duration,
    udp_idle_timeout: Duration,
}

#[derive(Debug, Default)]
pub struct FlowRuntimeUpdate {
    pub deltas: Vec<FlowDelta>,
    pub lifecycle_events: Vec<FlowLifecycleEvent>,
}

impl FlowRuntime {
    pub fn new(tcp_idle_timeout: Duration, udp_idle_timeout: Duration) -> Self {
        Self {
            flows: HashMap::new(),
            boot_id: "test-boot".to_owned(),
            tcp_idle_timeout,
            udp_idle_timeout,
        }
    }

    pub fn new_for_boot(
        boot_id: String,
        tcp_idle_timeout: Duration,
        udp_idle_timeout: Duration,
    ) -> Self {
        Self {
            flows: HashMap::new(),
            boot_id,
            tcp_idle_timeout,
            udp_idle_timeout,
        }
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    pub fn update(
        &mut self,
        current: impl IntoIterator<Item = (FlowKey, FlowCounters)>,
        now: Duration,
    ) -> FlowRuntimeUpdate {
        self.update_with_policy_ids(current, now, true)
    }

    pub fn update_with_policy_ids(
        &mut self,
        current: impl IntoIterator<Item = (FlowKey, FlowCounters)>,
        now: Duration,
        policy_ids_enabled: bool,
    ) -> FlowRuntimeUpdate {
        let mut update = FlowRuntimeUpdate::default();
        for (key, counters) in current {
            let state = self.flows.entry(key.clone()).or_insert(FlowRuntimeState {
                counters: FlowCounters::default(),
                last_activity: now,
                lifecycle_state: FlowState::Idle,
                ended: false,
                cached_policy_flow_id: None,
            });
            if counters.first_seen_ns != 0
                && state.counters.first_seen_ns != 0
                && counters.first_seen_ns != state.counters.first_seen_ns
            {
                if !state.ended {
                    let prev_first_seen = state.counters.first_seen_ns;
                    update.lifecycle_events.push(FlowLifecycleEvent {
                        key: key.clone(),
                        policy_flow_id: policy_ids_enabled
                            .then(|| state.policy_id(&self.boot_id, &key, prev_first_seen)),
                        first_seen_ns: prev_first_seen,
                        state: FlowState::End,
                    });
                }
                state.counters = FlowCounters::default();
                state.lifecycle_state = FlowState::Idle;
                state.ended = false;
                state.cached_policy_flow_id = None;
            }
            let packets = monotonic_delta(counters.packets, state.counters.packets);
            let bytes = monotonic_delta(counters.bytes, state.counters.bytes);
            state.counters = counters;
            if packets != 0 || bytes != 0 {
                state.last_activity = now;
                let cached_id = policy_ids_enabled
                    .then(|| state.policy_id(&self.boot_id, &key, counters.first_seen_ns));
                if !state.ended && state.lifecycle_state != FlowState::Active {
                    state.lifecycle_state = FlowState::Active;
                    update.lifecycle_events.push(FlowLifecycleEvent {
                        key: key.clone(),
                        policy_flow_id: cached_id.clone(),
                        first_seen_ns: counters.first_seen_ns,
                        state: FlowState::Active,
                    });
                }
                update.deltas.push(FlowDelta {
                    key: key.clone(),
                    policy_flow_id: cached_id,
                    packets,
                    bytes,
                    counters,
                });
            }
            /* Byte accounting above stays independent from lifecycle evidence.
             * A FIN/RST recorded by either hook ends only this direction; the
             * accumulated flag bit makes repeats and retransmits idempotent. */
            if !state.ended && tcp_close_evidence(counters.tcp_flags) {
                state.ended = true;
                state.lifecycle_state = FlowState::End;
                update.lifecycle_events.push(FlowLifecycleEvent {
                    key: key.clone(),
                    policy_flow_id: policy_ids_enabled
                        .then(|| state.policy_id(&self.boot_id, &key, counters.first_seen_ns)),
                    first_seen_ns: counters.first_seen_ns,
                    state: FlowState::End,
                });
            }
        }

        let boot_id = &self.boot_id;
        let tcp_idle_timeout = self.tcp_idle_timeout;
        let udp_idle_timeout = self.udp_idle_timeout;
        self.flows.retain(|key, state| {
            let timeout = if key.protocol == 17 {
                udp_idle_timeout
            } else {
                tcp_idle_timeout
            };
            let inactive_for = now.saturating_sub(state.last_activity);
            if inactive_for >= timeout {
                if !state.ended {
                    let first_seen = state.counters.first_seen_ns;
                    update.lifecycle_events.push(FlowLifecycleEvent {
                        key: key.clone(),
                        policy_flow_id: policy_ids_enabled
                            .then(|| state.policy_id(boot_id, key, first_seen)),
                        first_seen_ns: first_seen,
                        state: FlowState::End,
                    });
                }
                false
            } else {
                if inactive_for > Duration::ZERO && state.lifecycle_state == FlowState::Active {
                    state.lifecycle_state = FlowState::Idle;
                    let first_seen = state.counters.first_seen_ns;
                    update.lifecycle_events.push(FlowLifecycleEvent {
                        key: key.clone(),
                        policy_flow_id: policy_ids_enabled
                            .then(|| state.policy_id(boot_id, key, first_seen)),
                        first_seen_ns: first_seen,
                        state: FlowState::Idle,
                    });
                }
                true
            }
        });
        update
    }
}

/// Stable for one BPF flow lifetime and scoped to the current Agent boot.
/// Includes the raw map key and first-seen clock value so NAT aliases remain
/// distinct unless the Agent can prove their relationship.
#[must_use]
pub fn policy_flow_id(boot_id: &str, key: &FlowKey, first_seen_ns: u64) -> String {
    let mut hasher = Sha256::new();
    hasher.update(boot_id.as_bytes());
    hasher.update([key.ip_version, key.protocol, key.direction, key.hook]);
    hasher.update(key.ifindex.to_ne_bytes());
    hasher.update(key.source_address);
    hasher.update(key.destination_address);
    hasher.update(key.source_port.to_be_bytes());
    hasher.update(key.destination_port.to_be_bytes());
    hasher.update(first_seen_ns.to_ne_bytes());
    let digest = hasher.finalize();
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 32];
    for (idx, &byte) in digest[..16].iter().enumerate() {
        out[idx * 2] = HEX[(byte >> 4) as usize];
        out[idx * 2 + 1] = HEX[(byte & 0x0f) as usize];
    }
    String::from_utf8(out.to_vec()).expect("hex ASCII is valid UTF-8")
}

fn monotonic_delta(current: u64, previous: u64) -> u64 {
    current.checked_sub(previous).unwrap_or(current)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowDecodeError {
    KeySize(usize),
    ValueSize(usize),
}

impl fmt::Display for FlowDecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeySize(size) => write!(formatter, "flow key has {size} bytes, expected 44"),
            Self::ValueSize(size) => {
                write!(formatter, "flow value has {size} bytes, expected 40")
            }
        }
    }
}

impl std::error::Error for FlowDecodeError {}

#[cfg(test)]
mod tests {
    use super::{FlowCounters, FlowKey, FlowRuntime, FlowState};
    use crate::lifecycle::{TCP_FLAG_FIN, TCP_FLAG_RST};
    use std::collections::HashMap;
    use std::time::Duration;

    const TCP_ACK: u64 = 0x10;

    #[test]
    fn computes_non_repeating_monotonic_deltas() {
        let key = key(17);
        let mut poller = FlowRuntime::new(Duration::from_secs(120), Duration::from_secs(30));
        let first = poller.update(snapshot(&key, 10, 740), Duration::ZERO);
        assert_eq!((first.deltas[0].packets, first.deltas[0].bytes), (10, 740));
        assert!(
            poller
                .update(snapshot(&key, 10, 740), Duration::ZERO)
                .deltas
                .is_empty()
        );

        let next = poller.update(snapshot(&key, 25, 1_850), Duration::ZERO);
        assert_eq!((next.deltas[0].packets, next.deltas[0].bytes), (15, 1_110));
    }

    #[test]
    fn handles_counter_reset_and_entry_disappearance() {
        let key = key(6);
        let mut poller = FlowRuntime::new(Duration::from_secs(120), Duration::from_secs(30));
        poller.update(snapshot(&key, 100, 10_000), Duration::ZERO);

        let reset = poller.update(snapshot(&key, 3, 300), Duration::ZERO);
        assert_eq!((reset.deltas[0].packets, reset.deltas[0].bytes), (3, 300));
        assert!(
            poller
                .update(HashMap::new(), Duration::ZERO)
                .deltas
                .is_empty()
        );

        let reappeared = poller.update(snapshot(&key, 1, 100), Duration::ZERO);
        assert_eq!(
            (reappeared.deltas[0].packets, reappeared.deltas[0].bytes),
            (1, 100)
        );
    }

    #[test]
    fn lifecycle_shares_the_counter_state_and_expires_once() {
        let key = key(17);
        let mut runtime = FlowRuntime::new(Duration::from_secs(120), Duration::from_secs(30));
        let active = runtime.update(snapshot(&key, 1, 100), Duration::ZERO);
        assert_eq!(active.lifecycle_events[0].state, FlowState::Active);

        let idle = runtime.update(HashMap::new(), Duration::from_secs(1));
        assert_eq!(idle.lifecycle_events[0].state, FlowState::Idle);
        assert_eq!(idle.lifecycle_events[0].first_seen_ns, 1);
        let ended = runtime.update(HashMap::new(), Duration::from_secs(30));
        assert_eq!(ended.lifecycle_events[0].state, FlowState::End);
        assert_eq!(ended.lifecycle_events[0].first_seen_ns, 1);
        assert_eq!(runtime.len(), 0);
    }

    #[test]
    fn stable_policy_identity_changes_when_bpf_reports_a_new_flow_lifetime() {
        let key = key(17);
        let mut runtime = FlowRuntime::new_for_boot(
            "gateway-boot-1".to_owned(),
            Duration::from_secs(120),
            Duration::from_secs(30),
        );
        let first = runtime.update(
            [(
                key.clone(),
                FlowCounters {
                    packets: 1,
                    bytes: 100,
                    first_seen_ns: 10,
                    last_seen_ns: 10,
                    ..FlowCounters::default()
                },
            )],
            Duration::ZERO,
        );
        let first_id = first.deltas[0].policy_flow_id.clone().unwrap();
        let next = runtime.update(
            [(
                key.clone(),
                FlowCounters {
                    packets: 1,
                    bytes: 100,
                    first_seen_ns: 20,
                    last_seen_ns: 20,
                    ..FlowCounters::default()
                },
            )],
            Duration::from_secs(1),
        );
        let next_id = next.deltas[0].policy_flow_id.clone().unwrap();
        assert_ne!(first_id, next_id);
        assert_eq!(next.lifecycle_events[0].state, FlowState::End);
        assert_eq!(next.lifecycle_events[0].first_seen_ns, 10);
        assert_eq!(
            next.lifecycle_events[0].policy_flow_id.as_deref(),
            Some(first_id.as_str())
        );
        assert_eq!(next.lifecycle_events[1].state, FlowState::Active);
        assert_eq!(next.lifecycle_events[1].first_seen_ns, 20);
        assert_eq!(
            next.lifecycle_events[1].policy_flow_id.as_deref(),
            Some(next_id.as_str())
        );
    }

    #[test]
    fn application_flow_identity_is_not_generated_when_tracking_is_disabled() {
        let key = key(17);
        let mut runtime = FlowRuntime::new(Duration::from_secs(120), Duration::from_secs(30));
        let update = runtime.update_with_policy_ids(snapshot(&key, 1, 100), Duration::ZERO, false);
        assert!(update.deltas[0].policy_flow_id.is_none());
        assert!(update.lifecycle_events[0].policy_flow_id.is_none());
    }

    #[test]
    fn decodes_network_order_ports_and_native_counters() {
        let mut raw_key = [0; 44];
        raw_key[0] = 4;
        raw_key[1] = 17;
        raw_key[4..8].copy_from_slice(&7_u32.to_ne_bytes());
        raw_key[40..42].copy_from_slice(&47_000_u16.to_be_bytes());
        raw_key[42..44].copy_from_slice(&48_000_u16.to_be_bytes());
        let key = FlowKey::try_from(raw_key.as_slice()).unwrap();
        assert_eq!(
            (key.ifindex, key.source_port, key.destination_port),
            (7, 47_000, 48_000)
        );

        let mut raw_value = [0; 40];
        for (offset, value) in [(0, 2), (8, 148), (16, 10), (24, 20), (32, 0x12)] {
            raw_value[offset..offset + 8].copy_from_slice(&u64::to_ne_bytes(value));
        }
        let counters = FlowCounters::try_from(raw_value.as_slice()).unwrap();
        assert_eq!(counters.packets, 2);
        assert_eq!(counters.bytes, 148);
        assert_eq!(counters.tcp_flags, 0x12);
    }

    #[test]
    fn fin_closes_only_the_direction_that_carried_it() {
        let upload = tcp_key(1, 40_000, 443);
        let download = tcp_key(2, 443, 40_000);
        let mut runtime = FlowRuntime::new(Duration::from_secs(120), Duration::from_secs(30));
        runtime.update(
            [
                (upload.clone(), counters(4, 400, 10, TCP_ACK)),
                (download.clone(), counters(2, 200, 10, TCP_ACK)),
            ],
            Duration::ZERO,
        );

        let half_closed = runtime.update(
            [
                (upload.clone(), counters(5, 440, 10, TCP_ACK | TCP_FLAG_FIN)),
                (download.clone(), counters(2, 200, 10, TCP_ACK)),
            ],
            Duration::from_secs(1),
        );
        let ends: Vec<_> = half_closed
            .lifecycle_events
            .iter()
            .filter(|event| event.state == FlowState::End)
            .collect();
        assert_eq!(ends.len(), 1);
        assert_eq!(ends[0].key, upload);
        assert_eq!(ends[0].first_seen_ns, 10);

        // A single-direction FIN never ends the reverse direction.
        let reverse = runtime.update(
            [(
                download.clone(),
                counters(3, 260, 10, TCP_ACK | TCP_FLAG_RST),
            )],
            Duration::from_secs(2),
        );
        let ends: Vec<_> = reverse
            .lifecycle_events
            .iter()
            .filter(|event| event.state == FlowState::End)
            .collect();
        assert_eq!(ends.len(), 1);
        assert_eq!(ends[0].key, download);
        assert_eq!(ends[0].first_seen_ns, 10);
    }

    #[test]
    fn close_evidence_stays_scoped_to_its_interface_key() {
        let first = tcp_key(1, 40_000, 443);
        let mut second = first.clone();
        second.ifindex = 2;
        let mut runtime = FlowRuntime::new(Duration::from_secs(120), Duration::from_secs(30));
        runtime.update(
            [
                (first.clone(), counters(2, 200, 10, TCP_ACK)),
                (second.clone(), counters(2, 200, 10, TCP_ACK)),
            ],
            Duration::ZERO,
        );

        let update = runtime.update(
            [
                (first.clone(), counters(3, 240, 10, TCP_ACK | TCP_FLAG_FIN)),
                (second.clone(), counters(2, 200, 10, TCP_ACK)),
            ],
            Duration::from_secs(1),
        );
        let ends: Vec<_> = update
            .lifecycle_events
            .iter()
            .filter(|event| event.state == FlowState::End)
            .collect();
        assert_eq!(ends.len(), 1);
        assert_eq!(ends[0].key, first);
        assert_eq!(ends[0].first_seen_ns, 10);
    }

    #[test]
    fn repeated_close_evidence_and_expiry_emit_end_once() {
        let key = tcp_key(1, 40_000, 443);
        let mut runtime = FlowRuntime::new(Duration::from_secs(120), Duration::from_secs(30));
        let first = runtime.update(
            [(key.clone(), counters(3, 300, 10, TCP_ACK | TCP_FLAG_FIN))],
            Duration::ZERO,
        );
        assert_eq!(
            first
                .lifecycle_events
                .iter()
                .filter(|event| event.state == FlowState::End)
                .count(),
            1
        );

        let repeated = runtime.update(
            [(
                key.clone(),
                counters(3, 300, 10, TCP_ACK | TCP_FLAG_FIN | TCP_FLAG_RST),
            )],
            Duration::from_secs(1),
        );
        assert!(
            repeated
                .lifecycle_events
                .iter()
                .all(|event| event.state != FlowState::End)
        );

        let expired = runtime.update(HashMap::new(), Duration::from_secs(121));
        assert!(expired.lifecycle_events.is_empty());
        assert_eq!(runtime.len(), 0);
    }

    #[test]
    fn flag_only_close_ends_without_a_traffic_delta() {
        let key = tcp_key(1, 40_000, 443);
        let mut runtime = FlowRuntime::new(Duration::from_secs(120), Duration::from_secs(30));
        runtime.update(
            [(key.clone(), counters(7, 700, 10, TCP_ACK))],
            Duration::ZERO,
        );

        let ack_only = runtime.update(
            [(key.clone(), counters(7, 700, 10, TCP_ACK))],
            Duration::ZERO,
        );
        assert!(ack_only.lifecycle_events.is_empty());
        assert!(ack_only.deltas.is_empty());

        // A flag-only counter update must still end the direction, because
        // lifecycle evidence is independent from the byte delta.
        let close = runtime.update(
            [(key.clone(), counters(7, 700, 10, TCP_ACK | TCP_FLAG_FIN))],
            Duration::from_secs(2),
        );
        assert!(close.deltas.is_empty());
        assert_eq!(close.lifecycle_events.len(), 1);
        assert_eq!(close.lifecycle_events[0].state, FlowState::End);
        assert_eq!(close.lifecycle_events[0].first_seen_ns, 10);
        assert_eq!(close.lifecycle_events[0].key, key);
    }

    #[test]
    fn reused_tuple_does_not_repeat_an_already_reported_end() {
        let key = tcp_key(1, 40_000, 443);
        let mut runtime = FlowRuntime::new(Duration::from_secs(120), Duration::from_secs(30));
        runtime.update(
            [(key.clone(), counters(1, 100, 10, TCP_ACK | TCP_FLAG_FIN))],
            Duration::ZERO,
        );

        let reused = runtime.update(
            [(key.clone(), counters(1, 100, 20, TCP_ACK))],
            Duration::from_secs(1),
        );
        assert!(
            reused
                .lifecycle_events
                .iter()
                .all(|event| event.state != FlowState::End)
        );
        assert!(
            reused
                .lifecycle_events
                .iter()
                .any(|event| { event.state == FlowState::Active && event.first_seen_ns == 20 })
        );

        // The old lifetime's FIN must not suppress the new lifetime's own end.
        let new_close = runtime.update(
            [(key.clone(), counters(2, 200, 20, TCP_ACK | TCP_FLAG_FIN))],
            Duration::from_secs(2),
        );
        let ends: Vec<_> = new_close
            .lifecycle_events
            .iter()
            .filter(|event| event.state == FlowState::End)
            .collect();
        assert_eq!(ends.len(), 1);
        assert_eq!(ends[0].first_seen_ns, 20);
    }

    #[test]
    fn traffic_after_close_keeps_accounting_without_a_second_end() {
        let key = tcp_key(1, 40_000, 443);
        let mut runtime = FlowRuntime::new(Duration::from_secs(120), Duration::from_secs(30));
        runtime.update(
            [(key.clone(), counters(3, 300, 10, TCP_ACK | TCP_FLAG_FIN))],
            Duration::ZERO,
        );

        // Same first_seen means the kernel still reports the same flow
        // lifetime. A reused tuple cannot be distinguished from retransmits,
        // so bytes stay accounted but no second End is fabricated.
        let retransmit = runtime.update(
            [(key.clone(), counters(4, 400, 10, TCP_ACK | TCP_FLAG_FIN))],
            Duration::from_secs(1),
        );
        assert_eq!(retransmit.deltas.len(), 1);
        assert_eq!(retransmit.deltas[0].packets, 1);
        assert!(
            retransmit
                .lifecycle_events
                .iter()
                .all(|event| event.state != FlowState::End)
        );
    }

    #[test]
    fn exact_bpf_key_round_trips_network_order_ports_and_hook() {
        let key = FlowKey {
            ip_version: 6,
            protocol: 17,
            direction: 1,
            hook: 2,
            ifindex: 0x0102_0304,
            source_address: [1; 16],
            destination_address: [2; 16],
            source_port: 0x1234,
            destination_port: 0x5678,
        };
        let bytes = key.bpf_key_bytes();
        assert_eq!(&bytes[..8], &[6, 17, 1, 2, 4, 3, 2, 1]);
        assert_eq!(&bytes[40..], &[0x12, 0x34, 0x56, 0x78]);
        assert_eq!(FlowKey::try_from(bytes.as_slice()).unwrap(), key);
    }

    fn tcp_key(hook: u8, source_port: u16, destination_port: u16) -> FlowKey {
        let mut key = key(6);
        key.hook = hook;
        key.source_port = source_port;
        key.destination_port = destination_port;
        key
    }

    fn counters(packets: u64, bytes: u64, first_seen_ns: u64, tcp_flags: u64) -> FlowCounters {
        FlowCounters {
            packets,
            bytes,
            first_seen_ns,
            last_seen_ns: first_seen_ns,
            tcp_flags,
        }
    }

    fn key(protocol: u8) -> FlowKey {
        FlowKey {
            ip_version: 4,
            protocol,
            direction: 0,
            hook: 0,
            ifindex: 1,
            source_address: [0; 16],
            destination_address: [0; 16],
            source_port: 1,
            destination_port: 2,
        }
    }

    fn snapshot(key: &FlowKey, packets: u64, bytes: u64) -> HashMap<FlowKey, FlowCounters> {
        HashMap::from([(
            key.clone(),
            FlowCounters {
                packets,
                bytes,
                first_seen_ns: 1,
                last_seen_ns: 2,
                tcp_flags: 0,
            },
        )])
    }
}
