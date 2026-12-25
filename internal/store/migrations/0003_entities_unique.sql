-- C04 D-12: global entity identity dedupe scope
CREATE UNIQUE INDEX IF NOT EXISTS idx_entities_hash_unique ON entities(content_hash);
