-- 0001_init.sql — initial Chronicle schema (plan §4 contract).
-- Forward-only; every object uses IF NOT EXISTS so re-application is a no-op.
-- Timestamps are RFC3339 UTC TEXT written by the application layer.

CREATE TABLE IF NOT EXISTS cases (
  id            INTEGER PRIMARY KEY,
  title         TEXT NOT NULL,
  status        TEXT NOT NULL DEFAULT 'open',      -- open|closed|readonly
  opened_at     TEXT NOT NULL,                      -- RFC3339 UTC
  closed_at     TEXT,
  summary       TEXT NOT NULL DEFAULT '',
  created_at    TEXT NOT NULL,
  updated_at    TEXT NOT NULL,
  deleted_at    TEXT                                  -- tombstone, never hard-delete
);

CREATE TABLE IF NOT EXISTS notes (
  id            INTEGER PRIMARY KEY,
  case_id       INTEGER NOT NULL REFERENCES cases(id),
  author        TEXT NOT NULL DEFAULT 'analyst',
  body          TEXT NOT NULL,
  created_at    TEXT NOT NULL,
  edited_at     TEXT,
  deleted_at    TEXT
);

CREATE TABLE IF NOT EXISTS note_history (                     -- append-only audit of note edits
  id            INTEGER PRIMARY KEY,
  note_id       INTEGER NOT NULL REFERENCES notes(id),
  body          TEXT NOT NULL,
  changed_at    TEXT NOT NULL,
  change        TEXT NOT NULL                    -- create|edit|delete
);

CREATE TABLE IF NOT EXISTS events (
  id            INTEGER PRIMARY KEY,
  case_id       INTEGER REFERENCES cases(id),
  occurred_at   TEXT NOT NULL,                    -- normalized UTC RFC3339
  time_start    TEXT,                              -- uncertainty interval (C04)
  time_end      TEXT,
  time_precision  TEXT NOT NULL DEFAULT 'exact',    -- exact|second|minute|hour|day|estimate
  kind          TEXT NOT NULL,                      -- auth|firewall|web|syslog|app|custom
  actor         TEXT,                                -- fictional subject
  action        TEXT NOT NULL,
  outcome       TEXT,
  raw_text      TEXT NOT NULL,                       -- preserved original line/node
  source_batch  INTEGER NOT NULL REFERENCES import_batches(id),
  source_sha256 TEXT NOT NULL,
  source_locator TEXT NOT NULL,
  content_hash  TEXT NOT NULL,                    -- for dedupe
  deleted_at    TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_case_time ON events(case_id, occurred_at, id);
CREATE INDEX IF NOT EXISTS idx_events_kind_time ON events(kind, occurred_at);
CREATE INDEX IF NOT EXISTS idx_events_hash     ON events(content_hash);

-- FTS5 full-text index (C05); system libsqlite3 3.45.1 has ENABLE_FTS5 (verified C01).
CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(
  raw_text, action, actor, outcome,
  content='events', content_rowid='id', tokenize='unicode61'
);

CREATE TABLE IF NOT EXISTS entities (
  id            INTEGER PRIMARY KEY,
  case_id       INTEGER REFERENCES cases(id),
  type          TEXT NOT NULL,                      -- person|host|ip|account|file|org
  name          TEXT NOT NULL,
  first_seen    TEXT, last_seen TEXT,
  content_hash  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS event_entities (
  event_id      INTEGER NOT NULL REFERENCES events(id),
  entity_id     INTEGER NOT NULL REFERENCES entities(id),
  role          TEXT NOT NULL DEFAULT 'mentioned',
  PRIMARY KEY (event_id, entity_id)
);
CREATE INDEX IF NOT EXISTS idx_entities_case ON entities(case_id, type, name);

CREATE TABLE IF NOT EXISTS findings (
  id            INTEGER PRIMARY KEY,
  case_id       INTEGER NOT NULL REFERENCES cases(id),
  title         TEXT NOT NULL,
  detail        TEXT NOT NULL,
  confidence    TEXT NOT NULL,                      -- low|medium|high
  created_at    TEXT NOT NULL,
  deleted_at    TEXT
);

CREATE TABLE IF NOT EXISTS correlations (
  id            INTEGER PRIMARY KEY,
  case_id       INTEGER NOT NULL REFERENCES cases(id),
  subject_a     TEXT NOT NULL, subject_b TEXT NOT NULL,
  metric        TEXT NOT NULL,                      -- e.g. cooccurrence, temporal-proximity
  value         REAL NOT NULL,
  confidence    TEXT NOT NULL,
  sources_json  TEXT NOT NULL,                      -- evidence pointers, JSON array
  alternatives_json TEXT NOT NULL,                  -- benign explanations (C06)
  computed_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS bookmarks (
  id INTEGER PRIMARY KEY, case_id INTEGER REFERENCES cases(id),
  event_id INTEGER NOT NULL REFERENCES events(id),
  label TEXT NOT NULL, created_at TEXT NOT NULL, deleted_at TEXT
);

CREATE TABLE IF NOT EXISTS import_batches (
  id INTEGER PRIMARY KEY, format TEXT NOT NULL, source_path TEXT NOT NULL,
  source_sha256 TEXT NOT NULL, bytes INTEGER NOT NULL,
  started_at TEXT NOT NULL, finished_at TEXT,
  status TEXT NOT NULL DEFAULT 'running',           -- running|done|failed|quarantined
  case_id       INTEGER REFERENCES cases(id),        -- nullable; set by associate flow (§5)
  stats_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS import_records (                       -- per-record recovery (C03)
  id INTEGER PRIMARY KEY, batch_id INTEGER NOT NULL REFERENCES import_batches(id),
  locator TEXT NOT NULL, status TEXT NOT NULL,       -- ok|quarantined|skipped-dup
  error TEXT, event_id INTEGER REFERENCES events(id)
);

CREATE TABLE IF NOT EXISTS audit_log (                              -- append-only (C02)
  id INTEGER PRIMARY KEY, at TEXT NOT NULL, actor TEXT NOT NULL,
  action TEXT NOT NULL, target TEXT NOT NULL, detail_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS schema_migrations (
  version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL, checksum TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_originals (                       -- D-5 immutability index
  id INTEGER PRIMARY KEY, batch_id INTEGER NOT NULL REFERENCES import_batches(id),
  stored_path TEXT NOT NULL, bytes INTEGER NOT NULL, sha256 TEXT NOT NULL,
  original_name TEXT NOT NULL, stored_at TEXT NOT NULL
);
