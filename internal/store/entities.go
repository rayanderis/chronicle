package store

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"chronicle/internal/sqlite"
)

// EntityRef is a structured reference to an entity extracted from source data.
// The importer populates this during normalization; LoadEvents persists it.
type EntityRef struct {
	Type string // person|host|ip|account|file|org
	Name string // the entity identifier (username, IP, hostname, etc.)
	Role string // src_ip|dst_ip|host|user|mentioned
}

// EntityHash computes the global identity hash for an entity reference.
// content_hash = sha256(type||\x00||name) hex — identical evidence regardless of case.
func EntityHash(ref EntityRef) string {
	h := sha256.New()
	h.Write([]byte(ref.Type))
	h.Write([]byte{0})
	h.Write([]byte(ref.Name))
	return hex.EncodeToString(h.Sum(nil))
}

// Entity is a persisted entity row from the entities table.
type Entity struct {
	ID          int64  `json:"id"`
	CaseID      *int64 `json:"case_id"`
	Type        string `json:"type"`
	Name        string `json:"name"`
	FirstSeen   string `json:"first_seen"`
	LastSeen    string `json:"last_seen"`
	ContentHash string `json:"content_hash"`
}

// EntityLink joins an entity to an event with a role.
type EntityLink struct {
	EventID  int64  `json:"event_id"`
	EntityID int64  `json:"entity_id"`
	Role     string `json:"role"`
	Type     string `json:"type"`
	Name     string `json:"name"`
}

// UpsertEntities inserts or updates entities and links them to events in a single transaction.
// This is the core C04 entity extraction and dedupe mechanism.
func (s *Store) UpsertEntities(tx *sqlite.DB, caseID *int64, eventID int64, refs []EntityRef, occurredAt string) error {
	if len(refs) == 0 {
		return nil
	}
	db := tx
	if db == nil {
		db = s.db
	}
	for _, ref := range refs {
		hash := EntityHash(ref)
		// Insert or get existing entity. The sqlite package exposes no
		// QueryRow helper, so use Query + a single Next/Scan (C04).
		entityID, err := s.queryEntityID(db, caseID, ref, hash, occurredAt)
		if err != nil {
			return fmt.Errorf("upsert entity %s/%s: %w", ref.Type, ref.Name, err)
		}
		// Link entity to event
		if eventID > 0 {
			err = db.Exec(`INSERT OR IGNORE INTO event_entities (event_id, entity_id, role)
				VALUES (?, ?, ?)`, eventID, entityID, ref.Role)
		}
		if err != nil {
			return fmt.Errorf("link entity %d to event %d: %w", entityID, eventID, err)
		}
	}
	return nil
}

// ListEventsByCase queries events for a case, filtering soft-deleted rows.
func (s *Store) ListEventsByCase(caseID int64, limit int) ([]EventRow, error) {
	if limit <= 0 {
		limit = 1000
	}
	r, err := s.db.Query(`SELECT id, case_id, occurred_at, time_precision, kind, actor, action,
		outcome, raw_text, source_locator, content_hash, source_batch
		FROM events WHERE case_id = ? AND deleted_at IS NULL ORDER BY occurred_at, id LIMIT ?`, caseID, limit)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	var out []EventRow
	for r.Next() {
		var e EventRow
		var cID any
		if err := r.Scan(&e.ID, &cID, &e.OccurredAt, &e.Precision, &e.Kind, &e.Actor,
			&e.Action, &e.Outcome, &e.RawText, &e.Locator, &e.ContentHash, &e.BatchID); err != nil {
			return nil, err
		}
		if n, ok := cID.(int64); ok {
			e.CaseID = &n
		}
		out = append(out, e)
	}
	return out, r.Err()
}

// ListEntities queries all entities, optionally filtered by case.
func (s *Store) ListEntities(caseID *int64, limit int) ([]Entity, error) {
	if limit <= 0 {
		limit = 10000
	}
	var r *sqlite.Rows
	var err error
	if caseID != nil {
		r, err = s.db.Query(`SELECT id, case_id, type, name, first_seen, last_seen, content_hash
			FROM entities WHERE case_id = ? ORDER BY type, name LIMIT ?`, *caseID, limit)
	} else {
		r, err = s.db.Query(`SELECT id, case_id, type, name, first_seen, last_seen, content_hash
			FROM entities ORDER BY type, name LIMIT ?`, limit)
	}
	if err != nil {
		return nil, err
	}
	defer r.Close()
	var out []Entity
	for r.Next() {
		var e Entity
		var cID any
		if err := r.Scan(&e.ID, &cID, &e.Type, &e.Name, &e.FirstSeen, &e.LastSeen, &e.ContentHash); err != nil {
			return nil, err
		}
		if n, ok := cID.(int64); ok {
			e.CaseID = &n
		}
		out = append(out, e)
	}
	return out, r.Err()
}

// ListEntitiesForCase returns the distinct entities observed by a case's
// live events, resolved through the event_entities link table (C08).
// entities.case_id stays NULL until a case claims entity rows directly
// (C04 D-11), so case-scoped exports resolve entities via events, not
// the entities.case_id column.
func (s *Store) ListEntitiesForCase(caseID int64, limit int) ([]Entity, error) {
	if limit <= 0 {
		limit = 10000
	}
	r, err := s.db.Query(`SELECT DISTINCT e.id, e.case_id, e.type, e.name, e.first_seen, e.last_seen, e.content_hash
		FROM entities e
		JOIN event_entities ee ON ee.entity_id = e.id
		JOIN events ev ON ev.id = ee.event_id
		WHERE ev.case_id = ? AND ev.deleted_at IS NULL
		ORDER BY e.type, e.name LIMIT ?`, caseID, limit)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	var out []Entity
	for r.Next() {
		var e Entity
		var cID any
		if err := r.Scan(&e.ID, &cID, &e.Type, &e.Name, &e.FirstSeen, &e.LastSeen, &e.ContentHash); err != nil {
			return nil, err
		}
		if n, ok := cID.(int64); ok {
			e.CaseID = &n
		}
		out = append(out, e)
	}
	return out, r.Err()
}

// ListEventEntities queries all entities linked to an event.
func (s *Store) ListEventEntities(eventID int64) ([]EntityLink, error) {
	r, err := s.db.Query(`SELECT ee.event_id, ee.entity_id, ee.role, e.type, e.name
		FROM event_entities ee
		JOIN entities e ON e.id = ee.entity_id
		WHERE ee.event_id = ?
		ORDER BY ee.role, e.type, e.name`, eventID)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	var out []EntityLink
	for r.Next() {
		var link EntityLink
		if err := r.Scan(&link.EventID, &link.EntityID, &link.Role, &link.Type, &link.Name); err != nil {
			return nil, err
		}
		out = append(out, link)
	}
	return out, r.Err()
}

// EventFilter narrows the D-14 event read endpoint (C04).
type EventFilter struct {
	CaseID  *int64
	BatchID int64
	Kind    string
	Limit   int
}

// ListEvents filters live (non-tombstoned) events by case_id, batch_id and
// kind (C04 D-14). Empty filter values match any. limit is clamped to
// [1, 1000] with a default of 100. Results are ordered by occurred_at, id
// so the timeline renders chronologically.
func (s *Store) ListEvents(f EventFilter) ([]EventRow, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	where := []string{"deleted_at IS NULL"}
	args := []any{}
	if f.CaseID != nil {
		where = append(where, "case_id = ?")
		args = append(args, *f.CaseID)
	}
	if f.BatchID > 0 {
		where = append(where, "source_batch = ?")
		args = append(args, f.BatchID)
	}
	if f.Kind != "" {
		where = append(where, "kind = ?")
		args = append(args, f.Kind)
	}
	args = append(args, limit)
	q := `SELECT id, case_id, occurred_at, time_start, time_end, time_precision, kind, actor, action,
		outcome, raw_text, source_locator, content_hash, source_batch
		FROM events WHERE ` + strings.Join(where, " AND ") + `
		ORDER BY occurred_at, id LIMIT ?`
	r, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	var out []EventRow
	for r.Next() {
		var e EventRow
		var cID any
		var ts, te any
		if err := r.Scan(&e.ID, &cID, &e.OccurredAt, &ts, &te, &e.Precision, &e.Kind, &e.Actor,
			&e.Action, &e.Outcome, &e.RawText, &e.Locator, &e.ContentHash, &e.BatchID); err != nil {
			return nil, err
		}
		if n, ok := cID.(int64); ok {
			e.CaseID = &n
		}
		if x, ok := ts.(string); ok {
			e.TimeStart = &x
		}
		if x, ok := te.(string); ok {
			e.TimeEnd = &x
		}
		out = append(out, e)
	}
	return out, r.Err()
}

// GetEvent fetches one live event by id (C04 D-14). Returns
// ErrNotFound when the event does not exist or is tombstoned.
func (s *Store) GetEvent(id int64) (EventRow, error) {
	r, err := s.db.Query(`SELECT id, case_id, occurred_at, time_start, time_end, time_precision, kind, actor, action,
		outcome, raw_text, source_locator, content_hash, source_batch
		FROM events WHERE id = ? AND deleted_at IS NULL`, id)
	if err != nil {
		return EventRow{}, err
	}
	defer r.Close()
	if !r.Next() {
		return EventRow{}, ErrNotFound
	}
	var e EventRow
	var cID any
	var ts, te any
	if err := r.Scan(&e.ID, &cID, &e.OccurredAt, &ts, &te, &e.Precision, &e.Kind, &e.Actor,
		&e.Action, &e.Outcome, &e.RawText, &e.Locator, &e.ContentHash, &e.BatchID); err != nil {
		return EventRow{}, err
	}
	if n, ok := cID.(int64); ok {
		e.CaseID = &n
	}
	if x, ok := ts.(string); ok {
		e.TimeStart = &x
	}
	if x, ok := te.(string); ok {
		e.TimeEnd = &x
	}
	return e, nil
}

// EntityCount is an entity plus its live-event linkage count (C04 D-14).
type EntityCount struct {
	Entity
	EventCount int64 `json:"event_count"`
}

// ListEntitiesWithCounts returns entities with the number of live
// (non-tombstoned) events each is linked to, via a correlated
// subquery (C04 D-14).
func (s *Store) ListEntitiesWithCounts(limit int) ([]EntityCount, error) {
	if limit <= 0 {
		limit = 10000
	}
	r, err := s.db.Query(`SELECT e.id, e.case_id, e.type, e.name, e.first_seen, e.last_seen, e.content_hash,
		(SELECT COUNT(*) FROM event_entities ee JOIN events ev ON ev.id = ee.event_id
		 WHERE ee.entity_id = e.id AND ev.deleted_at IS NULL)
		FROM entities e ORDER BY e.type, e.name LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	var out []EntityCount
	for r.Next() {
		var ec EntityCount
		var cID any
		if err := r.Scan(&ec.ID, &cID, &ec.Type, &ec.Name, &ec.FirstSeen, &ec.LastSeen,
			&ec.ContentHash, &ec.EventCount); err != nil {
			return nil, err
		}
		if n, ok := cID.(int64); ok {
			ec.CaseID = &n
		}
		out = append(out, ec)
	}
	return out, r.Err()
}

// queryEntityID performs the entity upsert and returns the entity id.
// INSERT ... ON CONFLICT(content_hash) DO UPDATE keeps global dedupe
// (first_seen=MIN, last_seen=MAX via MAX/MIN aggregates); the SELECT
// below resolves the id for both the insert and the conflict paths.
func (s *Store) queryEntityID(tx *sqlite.DB, caseID *int64, ref EntityRef, hash, occurredAt string) (int64, error) {
	// tx may be nil when the caller does not hold an open transaction;
	// fall back to the store's own connection in that case (C04).
	db := tx
	if db == nil {
		db = s.db
	}
	// A typed nil *int64 would fail bindValue (unsupported bind type),
	// so unwrap to a plain any nil before binding.
	var caseArg any
	if caseID != nil {
		caseArg = *caseID
	}
	err := db.Exec(`INSERT INTO entities (case_id, type, name, first_seen, last_seen, content_hash)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(content_hash) DO UPDATE SET
			first_seen = MIN(first_seen, excluded.first_seen),
			last_seen = MAX(last_seen, excluded.last_seen),
			case_id = COALESCE(case_id, excluded.case_id)`,
		caseArg, ref.Type, ref.Name, occurredAt, occurredAt, hash)
	if err != nil {
		return 0, err
	}
	r, err := db.Query(`SELECT id FROM entities WHERE content_hash = ?`, hash)
	if err != nil {
		return 0, err
	}
	defer r.Close()
	if r.Next() {
		var id int64
		if err := r.Scan(&id); err != nil {
			return 0, err
		}
		return id, nil
	}
	return 0, r.Err()
}
