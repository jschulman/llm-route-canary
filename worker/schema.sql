-- One row per recorded request. Written only by the llm-route-canary Worker.
CREATE TABLE IF NOT EXISTS hits (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  label TEXT NOT NULL,         -- a hostname label shaped like one this tool mints
  method TEXT,                 -- a common method, or "other"
  path TEXT,                   -- unlisted segments masked
  query TEXT,                  -- unlisted names and values masked
  ip TEXT,
  asn INTEGER,
  as_org TEXT,
  country TEXT,
  client TEXT,                 -- a client family from src/shared.ts, or null
  bait_sha256 TEXT NOT NULL    -- space-separated hashes of bait-shaped strings
);
-- The only index: every index adds a billed write per hit.
CREATE INDEX IF NOT EXISTS hits_label ON hits (label);
