-- C10 performance: events(occurred_at) index for ORDER BY + LIMIT optimization.
-- Without this index, the query planner drains the full FTS5 doclist for broad
-- MATCH terms (e.g., "connect" matches 250k of 1M rows) and builds a temp B-tree
-- for the ORDER BY, measuring ~94ms p95. With the index, the planner drives
-- events via idx_events_occurred_at in time order and stops at LIMIT, measuring
-- ~34ms p95 (2.8× faster). The index costs ~37 MB of disk.
CREATE INDEX IF NOT EXISTS idx_events_occurred_at ON events(occurred_at);
