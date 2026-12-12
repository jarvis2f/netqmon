-- Append-only history of gateway WAN addresses reported by the agent.
-- The collector inserts a row only when the address differs from the latest
-- recorded value, so updated_at marks when the address changed.
CREATE TABLE IF NOT EXISTS gateway_public_addresses (
  gateway_id TEXT NOT NULL REFERENCES gateways(id) ON DELETE CASCADE,
  address TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS gateway_public_addresses_latest
  ON gateway_public_addresses(gateway_id, updated_at DESC);
