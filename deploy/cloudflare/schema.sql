CREATE TABLE IF NOT EXISTS scans (
  id TEXT PRIMARY KEY,
  trace TEXT NOT NULL,
  pr INTEGER NOT NULL,
  head TEXT NOT NULL,
  status TEXT NOT NULL,
  created INTEGER NOT NULL,
  updated INTEGER NOT NULL,
  run TEXT UNIQUE,
  ticket TEXT,
  report TEXT,
  error TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS active_head ON scans(pr,head)
  WHERE status IN ('queued','running','awaiting_approval');
CREATE INDEX IF NOT EXISTS recent ON scans(created DESC);

-- One counter only. No public report, IP, URL or identifier is stored here.
CREATE TABLE IF NOT EXISTS explanation_budget (
  id INTEGER PRIMARY KEY CHECK (id=1),
  day INTEGER NOT NULL,
  used INTEGER NOT NULL,
  last_call INTEGER NOT NULL
);
