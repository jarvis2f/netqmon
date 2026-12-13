use std::fmt;

use crate::flow::FlowKey;

/// TCP flags are accumulated per direction, so FIN and RST are evidence that
/// only that direction closed. The reverse direction needs its own evidence
/// or the configured idle expiry.
pub const TCP_FLAG_FIN: u64 = 0x01;
pub const TCP_FLAG_RST: u64 = 0x04;

/// True once the direction carried FIN or RST. The accumulated bitmask makes
/// repeated or out-of-order FIN/RST observations idempotent.
#[must_use]
pub fn tcp_close_evidence(tcp_flags: u64) -> bool {
    tcp_flags & (TCP_FLAG_FIN | TCP_FLAG_RST) != 0
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowState {
    Active,
    Idle,
    End,
}

impl fmt::Display for FlowState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = match self {
            Self::Active => "active",
            Self::Idle => "idle",
            Self::End => "end",
        };
        formatter.write_str(value)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowLifecycleEvent {
    pub key: FlowKey,
    pub policy_flow_id: Option<String>,
    /// Monotonic first-seen clock of the BPF flow, identical to the value
    /// reported by the flow deltas for the same flow lifetime.
    pub first_seen_ns: u64,
    pub state: FlowState,
}

#[cfg(test)]
mod tests {
    use super::{TCP_FLAG_FIN, TCP_FLAG_RST, tcp_close_evidence};

    #[test]
    fn only_fin_and_rst_are_close_evidence() {
        assert!(!tcp_close_evidence(0));
        assert!(!tcp_close_evidence(0x02)); // SYN
        assert!(!tcp_close_evidence(0x12)); // SYN|ACK
        assert!(!tcp_close_evidence(0x18)); // PSH|ACK
        assert!(tcp_close_evidence(TCP_FLAG_FIN));
        assert!(tcp_close_evidence(TCP_FLAG_FIN | 0x10));
        assert!(tcp_close_evidence(TCP_FLAG_RST));
        assert!(tcp_close_evidence(TCP_FLAG_RST | 0x10));
    }
}
