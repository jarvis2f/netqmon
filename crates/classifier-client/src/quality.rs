use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct QualityStream {
    pub gateway_id: String,
    pub path_id: String,
    pub family: String,
    pub direction: String,
    pub checkpoint: Option<String>,
    pub windows: Vec<QualityWindow>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct QualityWindow {
    pub bucket_start: i64,
    pub utilization_permille: Option<u16>,
    pub rtt_ms: Option<u32>,
    pub target_count: u16,
    pub elevated_targets: u16,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_rtts: Vec<(u64, u32)>,
    pub qdisc_drops: u64,
    pub retransmits: u64,
    pub gap: bool,
    pub route_changed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct QualityResult {
    pub checkpoint: String,
    pub events: Vec<QualityEvent>,
    pub removed_event_ids: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct QualityEvent {
    pub event_id: String,
    pub kind: String,
    pub status: String,
    pub started_at: i64,
    pub updated_at: i64,
    pub confidence: u8,
    pub evidence: Vec<String>,
}
