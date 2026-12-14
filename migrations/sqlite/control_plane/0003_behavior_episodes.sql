-- Lightweight persisted history of confirmed traffic behavior episodes.
-- Rows are written only when a tracked behavior enters active state, updates
-- peak/latest counters while active, or transitions to resolved/stale.
CREATE TABLE IF NOT EXISTS behavior_episodes (
  gateway_id TEXT NOT NULL REFERENCES gateways(id) ON DELETE CASCADE,
  device_mac BLOB NOT NULL,
  behavior_id TEXT NOT NULL,
  stable_group_id TEXT NOT NULL,
  rule_version TEXT NOT NULL,
  active_since_window_end_ms INTEGER NOT NULL,
  group_kind TEXT NOT NULL,
  client_ip TEXT,
  protocol INTEGER,
  client_port INTEGER,
  state TEXT NOT NULL,
  started_at_ms INTEGER NOT NULL,
  ended_at_ms INTEGER,
  last_evaluated_window_end_ms INTEGER NOT NULL,
  peak_consecutive_hits INTEGER NOT NULL,
  peak_window_from_ms INTEGER NOT NULL,
  peak_window_to_ms INTEGER NOT NULL,
  peak_evidence_json TEXT NOT NULL,
  updated_at_ms INTEGER NOT NULL,
  PRIMARY KEY (
    gateway_id,
    device_mac,
    behavior_id,
    stable_group_id,
    rule_version,
    active_since_window_end_ms
  )
);

CREATE INDEX IF NOT EXISTS idx_behavior_episodes_window
  ON behavior_episodes (last_evaluated_window_end_ms DESC, started_at_ms DESC);

CREATE INDEX IF NOT EXISTS idx_behavior_episodes_device_window
  ON behavior_episodes (gateway_id, device_mac, last_evaluated_window_end_ms DESC);
