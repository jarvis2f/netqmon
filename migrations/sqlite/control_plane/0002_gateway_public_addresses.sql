-- Append-only history of normalized gateway WAN addresses reported by the
-- agent. seq is a per-gateway change counter: it orders rows independently of
-- the wall clock, so a clock step cannot hide a newer address. The collector
-- inserts a row only when the address differs from the latest value.
CREATE TABLE IF NOT EXISTS gateway_public_addresses (
  gateway_id TEXT NOT NULL REFERENCES gateways(id) ON DELETE CASCADE,
  seq INTEGER NOT NULL,
  address TEXT NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (gateway_id, seq)
);
