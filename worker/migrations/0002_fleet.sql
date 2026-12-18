ALTER TABLE scans ADD COLUMN score INTEGER;
ALTER TABLE scans ADD COLUMN grade TEXT;
ALTER TABLE scans ADD COLUMN job_id TEXT;
CREATE INDEX idx_scans_job ON scans (job_id);

CREATE TABLE watchlist (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  host TEXT NOT NULL,
  port INTEGER NOT NULL,
  protocol TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  UNIQUE (host, port, protocol)
);

CREATE TABLE events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  host TEXT NOT NULL,
  port INTEGER NOT NULL,
  protocol TEXT NOT NULL,
  from_verdict TEXT,
  to_verdict TEXT NOT NULL,
  from_score INTEGER,
  to_score INTEGER,
  at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE jobs (
  id TEXT PRIMARY KEY,
  label TEXT,
  total INTEGER NOT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
