CREATE TABLE scans (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  host TEXT NOT NULL,
  port INTEGER NOT NULL,
  protocol TEXT NOT NULL,
  verdict TEXT NOT NULL,
  detail TEXT NOT NULL,         -- JSON result
  scanned_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE INDEX idx_scans_target ON scans (host, port, scanned_at DESC);
