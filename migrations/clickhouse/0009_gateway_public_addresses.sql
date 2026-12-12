-- Append-only history of gateway WAN addresses reported by the agent.
-- The collector inserts a row only when the address differs from the latest
-- recorded value, so updated_at marks when the address changed.
CREATE TABLE IF NOT EXISTS gateway_public_addresses (
  gateway_id String,
  address String,
  updated_at Int64
) ENGINE = MergeTree()
ORDER BY (gateway_id, updated_at);
