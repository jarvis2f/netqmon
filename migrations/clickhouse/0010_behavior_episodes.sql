-- Lightweight persisted history of confirmed traffic behavior episodes.
-- ReplacingMergeTree deduplicates updates by updated_at_ms and marks late
-- refold retractions with retracted = 1 so queries filter them without mutations.
CREATE TABLE IF NOT EXISTS behavior_episodes (
  gateway_id String,
  device_mac String,
  behavior_id LowCardinality(String),
  stable_group_id String,
  rule_version LowCardinality(String),
  active_since_window_end_ms Int64,
  group_kind LowCardinality(String),
  client_ip Nullable(String),
  protocol Nullable(UInt8),
  client_port Nullable(UInt16),
  state LowCardinality(String),
  retracted UInt8 DEFAULT 0,
  started_at_ms Int64,
  ended_at_ms Nullable(Int64),
  last_evaluated_window_end_ms Int64,
  peak_consecutive_hits UInt64,
  peak_window_from_ms Int64,
  peak_window_to_ms Int64,
  peak_evidence_json String,
  updated_at_ms Int64
) ENGINE = ReplacingMergeTree(updated_at_ms)
ORDER BY (
  gateway_id,
  device_mac,
  behavior_id,
  stable_group_id,
  rule_version,
  active_since_window_end_ms
)
TTL toDateTime(intDiv(last_evaluated_window_end_ms, 1000)) + INTERVAL 30 DAY;
