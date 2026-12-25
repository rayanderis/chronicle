-- Migration 0002: enforce uniqueness on events.content_hash to prevent
-- dedupe races under concurrent imports (review finding F3).
-- The existing non-unique index idx_events_hash is replaced by a UNIQUE index.
DROP INDEX IF EXISTS idx_events_hash;
CREATE UNIQUE INDEX IF NOT EXISTS idx_events_hash_unique ON events(content_hash);
