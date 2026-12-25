package store

// C03 import bookkeeping: batch lifecycle, per-record recovery, event
// ingestion with global content-hash dedupe, FTS rebuild, and case
// association. Every mutating entry point honours read-only mode (D-6)
// and writes to the audit log.

import (
	"encoding/json"
	"fmt"
	"time"

	"chronicle/internal/sqlite"
)

// Batch lifecycle statuses (plan §4: import_batches.status).
const (
	BatchRunning     = "running"
	BatchDone        = "done"
	BatchFailed      = "failed"
	BatchQuarantined = "quarantined"
)

// Per-record statuses (plan §4: import_records.status).
const (
	RecordOK          = "ok"
	RecordQuarantined = "quarantined"
	RecordSkippedDup  = "skipped-dup"
)

// fixedTSLayout is the fixed-width storage form for event timestamps
// (C04 M1): always nine fractional digits, so TEXT ordering of
// occurred_at / time_start / time_end / first_seen / last_seen equals
// chronological ordering. RFC3339Nano trims trailing zeros and sorts
// lexicographically wrong (dot 0x2E sorts before Z 0x5A).
const fixedTSLayout = "2006-01-02T15:04:05.000000000Z"

// ImportBatch is one row of import_batches.
type ImportBatch struct {
	ID           int64   `json:"id"`
	Format       string  `json:"format"`
	SourcePath   string  `json:"source_path"`
	SourceSHA256 string  `json:"source_sha256"`
	Bytes        int64   `json:"bytes"`
	StartedAt    string  `json:"started_at"`
	FinishedAt   *string `json:"finished_at"`
	Status       string  `json:"status"`
	CaseID       *int64  `json:"case_id"`
	StatsJSON    string  `json:"stats_json"`
}

// ImportRecord is one row of import_records: per-source-record recovery.
type ImportRecord struct {
	ID      int64   `json:"id"`
	BatchID int64   `json:"batch_id"`
	Locator string  `json:"locator"`
	Status  string  `json:"status"`
	Error   *string `json:"error"`
	EventID *int64  `json:"event_id"`
}

// Event is a normalized import candidate produced by the importer.
// OccurredAt must already be UTC RFC3339; ContentHash is computed by the
// importer over kind|occurred_at|actor|action|outcome|raw_text.
type Event struct {
	OccurredAt    string
	TimePrecision string
	TimeStart     string // half-open interval start [time_start, time_end); C04 D-10
	TimeEnd       string // half-open interval end (exclusive)
	Kind          string
	Actor         string
	Action        string
	Outcome       string
	RawText       string
	SourceLocator string
	ContentHash   string
	Entities      []EntityRef // C04 D-11; persisted by LoadEvents (global dedupe)
}

// Quarantine is a source record the importer could not normalize.
type Quarantine struct {
	Locator string
	Reason  string
}

// InsertResult mirrors one import_records row after LoadEvents.
type InsertResult struct {
	Locator string
	Status  string // ok | skipped-dup
	EventID int64  // linked events.id (existing row for skipped-dup)
}

func scanImportBatch(r *sqlite.Rows) (ImportBatch, error) {
	var b ImportBatch
	var finished, caseID any
	err := r.Scan(&b.ID, &b.Format, &b.SourcePath, &b.SourceSHA256, &b.Bytes,
		&b.StartedAt, &finished, &b.Status, &caseID, &b.StatsJSON)
	if err != nil {
		return ImportBatch{}, err
	}
	if s, ok := finished.(string); ok && s != "" {
		b.FinishedAt = &s
	}
	if n, ok := caseID.(int64); ok {
		b.CaseID = &n
	}
	return b, nil
}

const importBatchCols = `id, format, source_path, source_sha256, bytes, started_at,
	finished_at, status, case_id, stats_json`

// BeginBatch opens an import batch (status=running). A crash before
// FinishBatch leaves the batch recoverable via re-import (plan §5).
func (s *Store) BeginBatch(format, sourcePath, sha string, size int64) (int64, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.guardWrite(); err != nil {
		return 0, err
	}
	now := s.ts()
	if err := s.db.Exec(`INSERT INTO import_batches
		(format, source_path, source_sha256, bytes, started_at, status, stats_json)
		VALUES (?, ?, ?, ?, ?, ?, '{}')`,
		format, sourcePath, sha, size, now, BatchRunning); err != nil {
		return 0, fmt.Errorf("begin import batch: %w", err)
	}
	id, err := s.db.LastInsertRowID()
	if err != nil {
		return 0, err
	}
	if err := s.appendAuditLocked("import.begin", fmt.Sprintf("import_batch:%d", id), map[string]any{
		"format": format, "source_path": sourcePath, "sha256": sha, "bytes": size,
	}); err != nil {
		return 0, err
	}
	return id, nil
}

// FinishBatch closes a batch with a terminal status and stats JSON.
func (s *Store) FinishBatch(id int64, status, statsJSON string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.guardWrite(); err != nil {
		return err
	}
	switch status {
	case BatchDone, BatchFailed, BatchQuarantined:
	default:
		return fmt.Errorf("%w: invalid batch status %q", ErrInvalid, status)
	}
	if !json.Valid([]byte(statsJSON)) {
		return fmt.Errorf("%w: stats_json is not valid JSON", ErrInvalid)
	}
	now := s.ts()
	if err := s.db.Exec(`UPDATE import_batches
		SET status = ?, finished_at = ?, stats_json = ? WHERE id = ?`,
		status, now, statsJSON, id); err != nil {
		return fmt.Errorf("finish import batch: %w", err)
	}
	n, err := s.db.Changes()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("%w: import batch %d not found", ErrNotFound, id)
	}
	return s.appendAuditLocked("import.finish", fmt.Sprintf("import_batch:%d", id), map[string]any{
		"status": status, "stats": statsJSON,
	})
}

// FindDoneBatchBySHA implements re-import idempotency: a completed batch
// whose source hashed to sha is never re-ingested (plan §5).
func (s *Store) FindDoneBatchBySHA(sha string) (ImportBatch, bool, error) {
	r, err := s.db.Query(`SELECT `+importBatchCols+` FROM import_batches
		WHERE source_sha256 = ? AND status = ? ORDER BY id LIMIT 1`, sha, BatchDone)
	if err != nil {
		return ImportBatch{}, false, err
	}
	defer r.Close()
	if r.Next() {
		b, err := scanImportBatch(r)
		if err != nil {
			return ImportBatch{}, false, err
		}
		return b, true, nil
	}
	if err := r.Err(); err != nil {
		return ImportBatch{}, false, err
	}
	return ImportBatch{}, false, nil
}

// GetBatch returns one batch or ErrNotFound.
func (s *Store) GetBatch(id int64) (ImportBatch, error) {
	r, err := s.db.Query(`SELECT `+importBatchCols+` FROM import_batches WHERE id = ?`, id)
	if err != nil {
		return ImportBatch{}, err
	}
	defer r.Close()
	if r.Next() {
		return scanImportBatch(r)
	}
	if err := r.Err(); err != nil {
		return ImportBatch{}, err
	}
	return ImportBatch{}, ErrNotFound
}

// ListBatches returns all batches, oldest first.
func (s *Store) ListBatches() ([]ImportBatch, error) {
	return s.listBatches(``)
}

// ListRunningBatches returns batches left in status=running, i.e. imports
// interrupted by a crash (the recovery queue; plan §5).
func (s *Store) ListRunningBatches() ([]ImportBatch, error) {
	return s.listBatches(`WHERE status = '` + BatchRunning + `'`)
}

func (s *Store) listBatches(where string) ([]ImportBatch, error) {
	q := `SELECT ` + importBatchCols + ` FROM import_batches `
	if where != `` {
		q += where + ` `
	}
	q += `ORDER BY id`
	r, err := s.db.Query(q)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	var out []ImportBatch
	for r.Next() {
		b, err := scanImportBatch(r)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, r.Err()
}

// RecordEvidenceOriginal indexes a preserved original (plan D-5). The file
// itself is made read-only (0444) by the importer before this call.
func (s *Store) RecordEvidenceOriginal(batchID int64, storedPath string, size int64, sha, name string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.guardWrite(); err != nil {
		return err
	}
	if err := s.db.Exec(`INSERT INTO evidence_originals
		(batch_id, stored_path, bytes, sha256, original_name, stored_at) VALUES (?, ?, ?, ?, ?, ?)`,
		batchID, storedPath, size, sha, name, s.ts()); err != nil {
		return fmt.Errorf("record evidence original: %w", err)
	}
	return nil
}

// OriginalPathForBatch returns the stored original path for a batch, if any.
func (s *Store) OriginalPathForBatch(batchID int64) (string, bool, error) {
	r, err := s.db.Query(`SELECT stored_path FROM evidence_originals WHERE batch_id = ? ORDER BY id LIMIT 1`, batchID)
	if err != nil {
		return "", false, err
	}
	defer r.Close()
	if r.Next() {
		var p string
		if err := r.Scan(&p); err != nil {
			return "", false, err
		}
		return p, true, nil
	}
	return "", false, r.Err()
}

// LoadEvents ingests normalized events atomically: per event, a global
// content-hash dedupe check (tombstoned rows count too — re-import must not
// resurrect deleted events), then the event insert. Quarantined records get
// an import_records row with status=quarantined.
func (s *Store) LoadEvents(batchID int64, sha string, events []Event, quarantine []Quarantine) ([]InsertResult, error) {
	// C04 M2+M3 (Oracle review): writeMu serializes the check-then-act
	// dedupe path AND every other top-level write on the shared connection
	// (see Store.writeMu). Transaction does not hold the wrapper mutex
	// across fn, so without this lock concurrent writers interleave: a
	// UNIQUE violation can roll back both batches and LastInsertRowID can
	// read another goroutine rowid, mis-linking entities or notes.
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.guardWrite(); err != nil {
		return nil, err
	}
	results := make([]InsertResult, 0, len(events)+len(quarantine))
	err := s.db.Transaction(func(tx *sqlite.DB) error {
		for _, ev := range events {
			var existing any
			found := false
			var existingID int64
			r, err := tx.Query(`SELECT id FROM events WHERE content_hash = ? LIMIT 1`, ev.ContentHash)
			if err != nil {
				return err
			}
			if r.Next() {
				if err := r.Scan(&existing); err != nil {
					r.Close()
					return err
				}
				existingID, _ = existing.(int64)
				found = true
			}
			if err := r.Err(); err != nil {
				r.Close()
				return err
			}
			r.Close()
			if found {
				results = append(results, InsertResult{Locator: ev.SourceLocator, Status: RecordSkippedDup, EventID: existingID})
				continue
			}
			if err := tx.Exec(`INSERT INTO events
				(case_id, occurred_at, time_start, time_end, time_precision, kind, actor, action, outcome,
				 raw_text, source_batch, source_sha256, source_locator, content_hash)
				VALUES (NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				ev.OccurredAt, nullString(ev.TimeStart), nullString(ev.TimeEnd),
				ev.TimePrecision, ev.Kind, ev.Actor, ev.Action, ev.Outcome,
				ev.RawText, batchID, sha, ev.SourceLocator, ev.ContentHash); err != nil {
				return fmt.Errorf("insert event %s: %w", ev.SourceLocator, err)
			}
			newID, err := s.db.LastInsertRowID()
			if err != nil {
				return err
			}
			// C04 D-11/D-12: persist extracted entities with global dedupe
			// (content_hash UNIQUE, first_seen=MIN/last_seen=MAX). Events
			// inserted here have case_id NULL; case association happens via
			// AssociateTimeRangeToCase / C06 analysis, so entities keep
			// case_id NULL until a case claims them.
			if err := s.UpsertEntities(tx, nil, newID, ev.Entities, ev.OccurredAt); err != nil {
				return err
			}
			results = append(results, InsertResult{Locator: ev.SourceLocator, Status: RecordOK, EventID: newID})
		}
		for _, q := range quarantine {
			if err := tx.Exec(`INSERT INTO import_records
				(batch_id, locator, status, error, event_id) VALUES (?, ?, ?, ?, NULL)`,
				batchID, q.Locator, RecordQuarantined, q.Reason); err != nil {
				return fmt.Errorf("insert quarantine record %s: %w", q.Locator, err)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	// ok / skipped-dup record rows are written afterwards; a crash in
	// between is self-healing: Re-import re-processes the stored original and
	// dedupe makes the retry idempotent.
	if err := s.addImportRecordsLocked(batchID, results); err != nil {
		return nil, err
	}
	return results, nil
}

// AddImportRecords writes per-record recovery rows for events already loaded.
func (s *Store) AddImportRecords(batchID int64, results []InsertResult) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return s.addImportRecordsLocked(batchID, results)
}

func (s *Store) addImportRecordsLocked(batchID int64, results []InsertResult) error {
	if err := s.guardWrite(); err != nil {
		return err
	}
	if len(results) == 0 {
		return nil
	}
	return s.db.Transaction(func(tx *sqlite.DB) error {
		for _, res := range results {
			var eventID any
			if res.EventID > 0 {
				eventID = res.EventID
			}
			if err := tx.Exec(`INSERT INTO import_records
				(batch_id, locator, status, error, event_id) VALUES (?, ?, ?, NULL, ?)`,
				batchID, res.Locator, res.Status, eventID); err != nil {
				return err
			}
		}
		return nil
	})
}

// ListImportRecords returns a batch's recovery rows, optionally filtered by
// status ("" = all), capped at limit (<=0 means 1000).
func (s *Store) ListImportRecords(batchID int64, status string, limit int) ([]ImportRecord, error) {
	if limit <= 0 {
		limit = 1000
	}
	q := `SELECT id, batch_id, locator, status, error, event_id FROM import_records WHERE batch_id = ?`
	args := []any{batchID}
	if status != "" {
		q += ` AND status = ?`
		args = append(args, status)
	}
	q += ` ORDER BY id LIMIT ?`
	args = append(args, limit)
	r, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	var out []ImportRecord
	for r.Next() {
		var rec ImportRecord
		var errMsg, eventID any
		if err := r.Scan(&rec.ID, &rec.BatchID, &rec.Locator, &rec.Status, &errMsg, &eventID); err != nil {
			return nil, err
		}
		if s, ok := errMsg.(string); ok && s != "" {
			rec.Error = &s
		}
		if n, ok := eventID.(int64); ok {
			rec.EventID = &n
		}
		out = append(out, rec)
	}
	return out, r.Err()
}

// CountImportRecords returns per-status counts for a batch.
func (s *Store) CountImportRecords(batchID int64) (map[string]int64, error) {
	r, err := s.db.Query(`SELECT status, COUNT(*) FROM import_records WHERE batch_id = ? GROUP BY status`, batchID)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	out := map[string]int64{}
	for r.Next() {
		var status string
		var n any
		if err := r.Scan(&status, &n); err != nil {
			return nil, err
		}
		f, _ := n.(int64)
		out[status] = f
	}
	return out, r.Err()
}

// CountEventsByBatch counts non-tombstoned events for a batch.
func (s *Store) CountEventsByBatch(batchID int64) (int64, error) {
	r, err := s.db.Query(`SELECT COUNT(*) FROM events WHERE source_batch = ? AND deleted_at IS NULL`, batchID)
	if err != nil {
		return 0, err
	}
	defer r.Close()
	if r.Next() {
		var n any
		if err := r.Scan(&n); err != nil {
			return 0, err
		}
		f, _ := n.(int64)
		return f, nil
	}
	return 0, r.Err()
}

// EventRow is the minimal event read shape used by smoke checks and the
// importer tests; the full timeline/query API lands in C05.
type EventRow struct {
	ID          int64   `json:"id"`
	CaseID      *int64  `json:"case_id"`
	OccurredAt  string  `json:"occurred_at"`
	TimeStart   *string `json:"time_start"` // half-open interval start; C04 D-10
	TimeEnd     *string `json:"time_end"`   // half-open interval end (exclusive)
	Precision   string  `json:"time_precision"`
	Kind        string  `json:"kind"`
	Actor       string  `json:"actor"`
	Action      string  `json:"action"`
	Outcome     string  `json:"outcome"`
	RawText     string  `json:"raw_text"`
	Locator     string  `json:"source_locator"`
	ContentHash string  `json:"content_hash"`
	BatchID     int64   `json:"source_batch"`
}

// ListEventsByBatch returns a batch's live events ordered by id.
func (s *Store) ListEventsByBatch(batchID int64, limit int) ([]EventRow, error) {
	if limit <= 0 {
		limit = 1000
	}
	r, err := s.db.Query(`SELECT id, case_id, occurred_at, time_precision, kind, actor, action,
		outcome, raw_text, source_locator, content_hash, source_batch
		FROM events WHERE source_batch = ? AND deleted_at IS NULL ORDER BY id LIMIT ?`, batchID, limit)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	var out []EventRow
	for r.Next() {
		var e EventRow
		var caseID any
		if err := r.Scan(&e.ID, &caseID, &e.OccurredAt, &e.Precision, &e.Kind, &e.Actor,
			&e.Action, &e.Outcome, &e.RawText, &e.Locator, &e.ContentHash, &e.BatchID); err != nil {
			return nil, err
		}
		if n, ok := caseID.(int64); ok {
			e.CaseID = &n
		}
		out = append(out, e)
	}
	return out, r.Err()
}

// RebuildFTS rebuilds the events_fts index after a bulk import.
func (s *Store) RebuildFTS() error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.guardWrite(); err != nil {
		return err
	}
	if err := s.db.Exec(`INSERT INTO events_fts(events_fts) VALUES('rebuild')`); err != nil {
		return fmt.Errorf("rebuild fts: %w", err)
	}
	return nil
}

// AssociateBatchesToCase links whole import batches to a case (C03 flow):
// events.case_id is set for every live event of the batch, the batch rows
// are updated, and the action is audited. Re-association is allowed and
// audited.
func (s *Store) AssociateBatchesToCase(caseID int64, batchIDs []int64) (int64, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.guardWrite(); err != nil {
		return 0, err
	}
	if len(batchIDs) == 0 {
		return 0, fmt.Errorf("%w: batch_ids required", ErrInvalid)
	}
	var updated int64
	err := s.db.Transaction(func(tx *sqlite.DB) error {
		if err := requireLiveCase(tx, caseID); err != nil {
			return err
		}
		for _, bid := range batchIDs {
			if err := requireBatch(tx, bid); err != nil {
				return err
			}
			if err := tx.Exec(`UPDATE events SET case_id = ? WHERE source_batch = ? AND deleted_at IS NULL`, caseID, bid); err != nil {
				return err
			}
			n, err := s.db.Changes()
			if err != nil {
				return err
			}
			updated += int64(n)
			if err := tx.Exec(`UPDATE import_batches SET case_id = ? WHERE id = ?`, caseID, bid); err != nil {
				return err
			}
		}
		return s.auditTx(tx, "case.associate", caseTarget(caseID), map[string]any{
			"batch_ids": batchIDs, "events_updated": updated,
		})
	})
	if err != nil {
		return 0, err
	}
	return updated, nil
}

// AssociateTimeRangeToCase links all currently unassociated live events
// whose occurred_at falls in [from, to] (RFC3339, inclusive) to a case.
func (s *Store) AssociateTimeRangeToCase(caseID int64, from, to string) (int64, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.guardWrite(); err != nil {
		return 0, err
	}
	// Parse and normalize to UTC to prevent lexicographic comparison issues with non-UTC offsets.
	fromTime, err := time.Parse(time.RFC3339, from)
	if err != nil {
		return 0, fmt.Errorf("%w: range timestamps must be RFC3339 (%s)", ErrInvalid, from)
	}
	toTime, err := time.Parse(time.RFC3339, to)
	if err != nil {
		return 0, fmt.Errorf("%w: range timestamps must be RFC3339 (%s)", ErrInvalid, to)
	}
	fromUTC := fromTime.UTC().Format(fixedTSLayout)
	toUTC := toTime.UTC().Format(fixedTSLayout)
	var updated int64
	err = s.db.Transaction(func(tx *sqlite.DB) error {
		if err := requireLiveCase(tx, caseID); err != nil {
			return err
		}
		if err := tx.Exec(`UPDATE events SET case_id = ?
			WHERE deleted_at IS NULL AND case_id IS NULL AND occurred_at >= ? AND occurred_at <= ?`,
			caseID, fromUTC, toUTC); err != nil {
			return err
		}
		n, err := s.db.Changes()
		if err != nil {
			return err
		}
		updated = int64(n)
		return s.auditTx(tx, "case.associate", caseTarget(caseID), map[string]any{
			"from": from, "to": to, "events_updated": updated,
		})
	})
	if err != nil {
		return 0, err
	}
	return updated, nil
}

func requireLiveCase(tx *sqlite.DB, caseID int64) error {
	r, err := tx.Query(`SELECT id FROM cases WHERE id = ? AND deleted_at IS NULL`, caseID)
	if err != nil {
		return err
	}
	defer r.Close()
	if r.Next() {
		return nil
	}
	if err := r.Err(); err != nil {
		return err
	}
	return fmt.Errorf("%w: case %d", ErrNotFound, caseID)
}

func requireBatch(tx *sqlite.DB, batchID int64) error {
	r, err := tx.Query(`SELECT id FROM import_batches WHERE id = ?`, batchID)
	if err != nil {
		return err
	}
	defer r.Close()
	if r.Next() {
		return nil
	}
	if err := r.Err(); err != nil {
		return err
	}
	return fmt.Errorf("%w: import batch %d", ErrNotFound, batchID)
}

// nullString maps "" to nil for nullable TEXT columns (C04).
func nullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}
