-- Append-only history of normalized gateway WAN addresses reported by the
-- agent. seq is a per-gateway change counter that orders rows independently of
-- the wall clock. Rows expire after a year so the history stays bounded.
CREATE TABLE IF NOT EXISTS gateway_public_addresses (
  gateway_id String,
  seq UInt64,
  address String,
  updated_at Int64
) ENGINE = MergeTree()
ORDER BY (gateway_id, seq)
TTL toDateTime(intDiv(updated_at, 1000)) + INTERVAL 365 DAY;
