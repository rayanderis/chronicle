package store

// C05 — indexed timeline search (FTS5), grouping, bookmarks, keyset paging.
//
// Design decisions:
//
//  1. User-supplied search text is sanitized into double-quoted literal FTS5
//     tokens joined by explicit " AND ". No user input can introduce FTS5
//     syntax (column filters, NEAR, globs, bare operators). The '*' glob
//     character is stripped outright: quoting does NOT disable globs in FTS5
//     (empirically verified 2026-12-20, probe 2).
//  2. Search gates FTS membership via a shape chosen by measured selectivity
//     (C10 dispatch in SearchEvents): selective queries use a JOIN shape
//     (planner drives the FTS doclist, p95 ~13 ms); broad queries use a
//     correlated EXISTS (events_fts.rowid = e.id) so the planner drives
//     events via idx_events_occurred_at in ORDER BY order and stops at
//     LIMIT (p95 94->34 ms, probe 2026-12-22). Both shapes filter
//     deleted_at IS NULL, so tombstoned events never leak through the
//     index. Group queries keep the JOIN shape (no gate measures them).
//     TombstoneEvent issues the external-content 'delete' command so the
//     index itself is kept clean (D-5 evidence preservation: the row stays).
//  3. Paging is keyset on (occurred_at, id): occurred_at is fixed-width
//     9-fraction-second TEXT (C04 M1 / imports.go fixedTSLayout), so TEXT
//     order == chronological order. Cursor = base64url("<occurred_at>|<id>")
//     using RawURLEncoding (no padding).
//  4. Bookmarks are soft-deleted (deleted_at) like every other entity;
//     listing joins events so bookmarks of tombstoned events are hidden.

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"time"

	"chronicle/internal/sqlite"
)

const (
	c05DefaultLimit = 100
	c05MaxLimit     = 1000
)

// c10BroadMatchThreshold is the FTS match-count ceiling above which
// SearchEvents switches from the JOIN shape to the EXISTS (time-index
// scan) shape. The dispatch count is unfiltered (no where() facets):
// dispatch is a plan-selection heuristic, not a correctness gate -- both
// shapes return identical rows in identical order regardless of the count
// (pinned by TestC10DispatchShapeEquivalence in timeline_dispatch_test.go).
// Gate queries sit ~5x below (selective ~2k) and ~25x above (broad 250k);
// either shape is fast near the boundary. A var, not a const, so unit
// tests can force each shape.
var c10BroadMatchThreshold = 10000

// eventRowCols is the shared SELECT column list for events, in scan order.
// All columns are qualified with the "e" alias so the same list works for
// both query shapes (FTS join-back and filter-only).
const eventRowCols = `e.id, e.case_id, e.occurred_at, e.time_precision, e.kind, e.actor,
	e.action, e.outcome, e.raw_text, e.source_locator, e.content_hash, e.source_batch`

// TimelineFilter narrows a timeline search or group query.
//
// Q is free-text user input; it is sanitized (sanitizeFTSQuery) and never
// reaches FTS5 as syntax. Empty Q means "no text constraint". From/To are
// inclusive-start / half-open-end bounds (D-10); they may be given in any
// layout parseTimeBound accepts and are normalized to the fixed 9-fraction
// UTC layout before comparison. Cursor is an opaque keyset cursor from a
// previous page (empty = first page); it is not user-facing syntax.
type TimelineFilter struct {
	Q       string
	CaseID  *int64
	Kind    string
	Actor   string
	Outcome string
	From    string
	To      string
	Limit   int
	Cursor  string
}

// TimelineGroup is one bucket of a GroupTimeline result.
type TimelineGroup struct {
	Key   string `json:"key"`
	Count int64  `json:"count"`
}

// Bookmark is a saved reference to a timeline event (C05).
type Bookmark struct {
	ID        int64  `json:"id"`
	EventID   int64  `json:"event_id"`
	CaseID    *int64 `json:"case_id"`
	Label     string `json:"label"`
	CreatedAt string `json:"created_at"`
}

// BookmarkFilter narrows ListBookmarks. Zero values mean "no constraint".
type BookmarkFilter struct {
	EventID *int64
	CaseID  *int64
}

// sanitizeFTSQuery turns user-supplied search text into a sequence of
// double-quoted literal FTS5 tokens joined by explicit " AND ".
//
// Each whitespace-delimited token has embedded double quotes doubled (FTS5
// string escaping) and any '*' stripped outright — a quoted "foo*" still
// globs in FTS5, so quoting alone cannot neutralise it. Tokens that become
// empty (e.g. a bare "*") are dropped; if nothing survives, the result is
// "" and callers fall back to the filter-only query shape. An emitted ""
// phrase would match zero rows, which would silently hide all results.
func sanitizeFTSQuery(q string) string {
	toks := strings.Fields(q)
	if len(toks) == 0 {
		return ""
	}
	parts := make([]string, 0, len(toks))
	for _, t := range toks {
		t = strings.ReplaceAll(t, `"`, `""`)
		t = strings.ReplaceAll(t, "*", "")
		if t == "" {
			continue
		}
		parts = append(parts, `"`+t+`"`)
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, " AND ")
}

// parseTimeBound normalizes a user-supplied time bound to the fixed-width
// 9-fraction-second UTC layout used by events.occurred_at, so bound
// comparisons are exact string comparisons. Accepts the fixed storage
// layout, RFC3339 (with or without offset/fraction), bare datetime, and
// bare date (interpreted as UTC midnight).
func parseTimeBound(s string) (string, error) {
	layouts := []string{
		fixedTSLayout,
		time.RFC3339,
		"2006-01-02T15:04:05",
		"2006-01-02",
	}
	for _, l := range layouts {
		if t, err := time.Parse(l, s); err == nil {
			return t.UTC().Format(fixedTSLayout), nil
		}
	}
	return "", fmt.Errorf("%w: invalid time bound %q", ErrInvalid, s)
}

// encodeCursor builds the opaque keyset cursor for the row (occurred_at, id).
func encodeCursor(occurredAt string, id int64) string {
	raw := occurredAt + "|" + strconv.FormatInt(id, 10)
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

// decodeCursor reverses encodeCursor. Malformed cursors are ErrInvalid.
func decodeCursor(s string) (string, int64, error) {
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return "", 0, fmt.Errorf("%w: malformed cursor", ErrInvalid)
	}
	sep := bytes.IndexByte(raw, '|')
	if sep <= 0 {
		return "", 0, fmt.Errorf("%w: malformed cursor", ErrInvalid)
	}
	id, err := strconv.ParseInt(string(raw[sep+1:]), 10, 64)
	if err != nil || id <= 0 {
		return "", 0, fmt.Errorf("%w: malformed cursor", ErrInvalid)
	}
	// Oracle F4: the timestamp half must be canonical fixed-width UTC,
	// not merely base64-decodable — otherwise a crafted cursor could
	// inject an arbitrary string into the keyset comparison.
	ts := string(raw[:sep])
	if _, err := time.Parse(fixedTSLayout, ts); err != nil {
		return "", 0, fmt.Errorf("%w: malformed cursor timestamp", ErrInvalid)
	}
	return ts, id, nil
}

// where builds the AND-joined predicate shared by SearchEvents and
// GroupTimeline, plus its bound arguments. Columns are qualified with the
// "e" alias so the builder works for both query shapes. The tombstone
// filter is applied by the callers (it differs per shape), not here.
func (f TimelineFilter) where() (string, []any, error) {
	var conds []string
	var args []any
	if f.CaseID != nil {
		conds = append(conds, "e.case_id = ?")
		args = append(args, *f.CaseID)
	}
	if f.Kind != "" {
		conds = append(conds, "e.kind = ?")
		args = append(args, f.Kind)
	}
	if f.Actor != "" {
		conds = append(conds, "e.actor = ?")
		args = append(args, f.Actor)
	}
	if f.Outcome != "" {
		conds = append(conds, "e.outcome = ?")
		args = append(args, f.Outcome)
	}
	if f.From != "" {
		b, err := parseTimeBound(f.From)
		if err != nil {
			return "", nil, err
		}
		conds = append(conds, "e.occurred_at >= ?")
		args = append(args, b)
	}
	if f.To != "" {
		b, err := parseTimeBound(f.To)
		if err != nil {
			return "", nil, err
		}
		conds = append(conds, "e.occurred_at < ?")
		args = append(args, b)
	}
	if f.Cursor != "" {
		ts, id, err := decodeCursor(f.Cursor)
		if err != nil {
			return "", nil, err
		}
		conds = append(conds, "((e.occurred_at > ?) OR (e.occurred_at = ? AND e.id > ?))")
		args = append(args, ts, ts, id)
	}
	if len(conds) == 0 {
		return "", nil, nil
	}
	return " AND " + strings.Join(conds, " AND "), args, nil
}

// scanEventRows drains query rows into EventRow values. The tombstone
// filter is part of each caller's query text, not this helper.
func scanEventRows(rows *sqlite.Rows) ([]EventRow, error) {
	defer rows.Close()
	out := make([]EventRow, 0)
	for rows.Next() {
		var e EventRow
		var cID any
		if err := rows.Scan(&e.ID, &cID, &e.OccurredAt, &e.Precision, &e.Kind, &e.Actor,
			&e.Action, &e.Outcome, &e.RawText, &e.Locator, &e.ContentHash, &e.BatchID); err != nil {
			return nil, err
		}
		if n, ok := cID.(int64); ok {
			e.CaseID = &n
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// SearchEvents runs an indexed timeline search and returns one page.
//
// The FTS5 query is built exclusively from sanitized literal tokens (see
// sanitizeFTSQuery); every row is joined back to events so tombstoned events
// never appear. Limit is clamped to [1, 1000] (default 100). The returned
// cursor is "" when the result set is exhausted.
func (s *Store) SearchEvents(f TimelineFilter) ([]EventRow, string, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = c05DefaultLimit
	}
	if limit > c05MaxLimit {
		limit = c05MaxLimit
	}
	match := sanitizeFTSQuery(f.Q)
	where, args, err := f.where()
	if err != nil {
		return nil, "", err
	}
	var query string
	var qargs []any
	if match != "" {
		// C10 selectivity dispatch: estimate the match count first (FTS5
		// count is cheap - ~6 ms for 250k matches at 1M rows), then pick
		// the shape whose plan the SQLite planner drives best. Both shapes
		// return identical rows in identical order; only the plan differs:
		//   - few matches  -> JOIN shape: the planner drives the FTS
		//     doclist and probes events by rowid (p95 ~13 ms selective).
		//   - many matches -> EXISTS shape: the planner drives events via
		//     idx_events_occurred_at in ORDER BY order and stops at LIMIT
		//     (p95 94->34 ms broad). The JOIN shape instead drains the
		//     whole doclist into a temp B-tree sort (p95 ~97-124 ms).
		// One shape cannot serve both ends: the EXISTS plan degrades to a
		// full time-index scan for selective queries (12.4 s at 0.1%,
		// run 33), and the JOIN plan pays the drain+sort for broad ones.
		n, err := s.countFTSMatches(match)
		if err != nil {
			return nil, "", err
		}
		if n > c10BroadMatchThreshold {
			query = `SELECT ` + eventRowCols + `
				FROM events e
				WHERE e.deleted_at IS NULL` + where + `
				AND EXISTS (SELECT 1 FROM events_fts
				          WHERE events_fts.rowid = e.id AND events_fts MATCH ?)
				ORDER BY e.occurred_at, e.id LIMIT ?`
			qargs = append(append([]any{}, args...), match)
		} else {
			query = `SELECT ` + eventRowCols + `
				FROM events_fts JOIN events e ON e.id = events_fts.rowid
				WHERE events_fts MATCH ? AND e.deleted_at IS NULL` + where + `
				ORDER BY e.occurred_at, e.id LIMIT ?`
			qargs = append([]any{match}, args...)
		}
	} else {
		query = `SELECT ` + eventRowCols + `
			FROM events e
			WHERE e.deleted_at IS NULL` + where + `
			ORDER BY e.occurred_at, e.id LIMIT ?`
		qargs = args
	}
	qargs = append(qargs, limit+1) // one extra row signals a next page
	rows, err := s.db.Query(query, qargs...)
	if err != nil {
		return nil, "", err
	}
	out, err := scanEventRows(rows)
	if err != nil {
		return nil, "", err
	}
	next := ""
	if len(out) > limit {
		last := out[limit-1]
		next = encodeCursor(last.OccurredAt, last.ID)
		out = out[:limit]
	}
	return out, next, nil
}

// countFTSMatches returns the number of FTS5 index entries matching the
// sanitized query. SearchEvents uses it to dispatch broad vs selective query
// shapes (C10). FTS5 count walks the posting list without materializing
// rows: ~6 ms for 250k matches at 1M rows (probe 2026-12-23).
func (s *Store) countFTSMatches(match string) (int, error) {
	rows, err := s.db.Query("SELECT count(*) FROM events_fts WHERE events_fts MATCH ?", match)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	if !rows.Next() {
		return 0, rows.Err()
	}
	var n int64
	if err := rows.Scan(&n); err != nil {
		return 0, err
	}
	return int(n), rows.Err()
}

// groupExpr maps the allowed group_by keys to a SQL expression over e.
// Only these five exact keys are accepted; anything else is ErrInvalid.
func groupExpr(groupBy string) (string, bool) {
	switch groupBy {
	case "day":
		return "substr(e.occurred_at, 1, 10)", true
	case "hour":
		return "substr(e.occurred_at, 1, 13)", true
	case "kind":
		return "e.kind", true
	case "actor":
		return "e.actor", true
	case "outcome":
		return "e.outcome", true
	}
	return "", false
}

// GroupTimeline buckets live timeline events by day, hour, kind, actor or
// outcome and returns the buckets ordered by key. The same TimelineFilter
// (text, facets, bounds, cursor) applies; tombstoned events are excluded.
func (s *Store) GroupTimeline(f TimelineFilter, groupBy string) ([]TimelineGroup, error) {
	expr, ok := groupExpr(groupBy)
	if !ok {
		return nil, fmt.Errorf("%w: unsupported group_by %q", ErrInvalid, groupBy)
	}
	match := sanitizeFTSQuery(f.Q)
	where, args, err := f.where()
	if err != nil {
		return nil, err
	}
	var query string
	var qargs []any
	if match != "" {
		query = `SELECT ` + expr + ` AS k, count(*) AS c
			FROM events_fts JOIN events e ON e.id = events_fts.rowid
			WHERE events_fts MATCH ? AND e.deleted_at IS NULL` + where + `
			GROUP BY k ORDER BY k`
		qargs = append([]any{match}, args...)
	} else {
		query = `SELECT ` + expr + ` AS k, count(*) AS c
			FROM events e
			WHERE e.deleted_at IS NULL` + where + `
			GROUP BY k ORDER BY k`
		qargs = args
	}
	rows, err := s.db.Query(query, qargs...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]TimelineGroup, 0)
	for rows.Next() {
		var g TimelineGroup
		if err := rows.Scan(&g.Key, &g.Count); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// eventTarget / bookmarkTarget mirror caseTarget/noteTarget audit targets.
func eventTarget(id int64) string    { return "event:" + strconv.FormatInt(id, 10) }
func bookmarkTarget(id int64) string { return "bookmark:" + strconv.FormatInt(id, 10) }

// anyText converts a scanned nullable column value to a string.
func anyText(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

// CreateBookmark saves a reference to a live timeline event. The bookmark
// inherits the event's case_id (nullable). Audit: bookmark.create.
func (s *Store) CreateBookmark(eventID int64, label string) (Bookmark, error) {
	if eventID <= 0 {
		return Bookmark{}, fmt.Errorf("%w: event id must be positive", ErrInvalid)
	}
	label = strings.TrimSpace(label)
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.guardWrite(); err != nil {
		return Bookmark{}, err
	}
	now := s.ts()
	var id int64
	var caseID *int64
	if err := s.db.Transaction(func(tx *sqlite.DB) error {
		var cVal any
		rows, err := tx.Query(`SELECT case_id FROM events WHERE id = ? AND deleted_at IS NULL`, eventID)
		if err != nil {
			return err
		}
		found := false
		if rows.Next() {
			found = true
			if err := rows.Scan(&cVal); err != nil {
				rows.Close()
				return err
			}
		} else if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		if !found {
			return ErrNotFound
		}
		var caseArg any
		if n, ok := cVal.(int64); ok {
			caseID = &n
			caseArg = n
		}
		if err := tx.Exec(
			`INSERT INTO bookmarks (case_id, event_id, label, created_at) VALUES (?, ?, ?, ?)`,
			caseArg, eventID, label, now); err != nil {
			return err
		}
		id2, err := tx.LastInsertRowID()
		if err != nil {
			return err
		}
		id = id2
		return s.auditTx(tx, "bookmark.create", bookmarkTarget(id), map[string]any{
			"event_id": eventID, "case_id": caseArg, "label": label,
		})
	}); err != nil {
		return Bookmark{}, err
	}
	return Bookmark{ID: id, EventID: eventID, CaseID: caseID, Label: label, CreatedAt: now}, nil
}

// DeleteBookmark soft-deletes a bookmark (tombstone). Missing or already
// tombstoned bookmarks are ErrNotFound. Audit: bookmark.delete.
func (s *Store) DeleteBookmark(id int64) error {
	if id <= 0 {
		return fmt.Errorf("%w: bookmark id must be positive", ErrInvalid)
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.guardWrite(); err != nil {
		return err
	}
	now := s.ts()
	return s.db.Transaction(func(tx *sqlite.DB) error {
		if err := tx.Exec(
			`UPDATE bookmarks SET deleted_at = ? WHERE id = ? AND deleted_at IS NULL`,
			now, id); err != nil {
			return err
		}
		if n, err := tx.Changes(); err == nil && n == 0 {
			return ErrNotFound
		}
		return s.auditTx(tx, "bookmark.delete", bookmarkTarget(id), map[string]any{"deleted_at": now})
	})
}

// ListBookmarks returns live bookmarks whose event is live, optionally
// filtered by the event's case or the event id. Ordered by id.
func (s *Store) ListBookmarks(f BookmarkFilter) ([]Bookmark, error) {
	conds := []string{"bm.deleted_at IS NULL", "e.deleted_at IS NULL"}
	var args []any
	if f.CaseID != nil {
		conds = append(conds, "bm.case_id = ?")
		args = append(args, *f.CaseID)
	}
	if f.EventID != nil {
		conds = append(conds, "bm.event_id = ?")
		args = append(args, *f.EventID)
	}
	query := `SELECT bm.id, bm.event_id, bm.case_id, bm.label, bm.created_at
		FROM bookmarks bm JOIN events e ON e.id = bm.event_id
		WHERE ` + strings.Join(conds, " AND ") + `
		ORDER BY bm.id`
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Bookmark, 0)
	for rows.Next() {
		var b Bookmark
		var cVal any
		if err := rows.Scan(&b.ID, &b.EventID, &cVal, &b.Label, &b.CreatedAt); err != nil {
			return nil, err
		}
		if n, ok := cVal.(int64); ok {
			b.CaseID = &n
		}
		out = append(out, b)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// TombstoneEvent soft-deletes a timeline event (D-5: the row is preserved;
// live reads filter deleted_at IS NULL) and issues the FTS5 external-content
// 'delete' command so the index stays consistent. Audit: event.tombstone.
func (s *Store) TombstoneEvent(id int64) error {
	if id <= 0 {
		return fmt.Errorf("%w: event id must be positive", ErrInvalid)
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.guardWrite(); err != nil {
		return err
	}
	now := s.ts()
	return s.db.Transaction(func(tx *sqlite.DB) error {
		// Read the current indexed column values first: the external-content
		// 'delete' command needs the exact values to remove the index entry.
		var rawText, action string
		var actorVal, outcomeVal any
		rows, err := tx.Query(
			`SELECT raw_text, action, actor, outcome FROM events WHERE id = ? AND deleted_at IS NULL`, id)
		if err != nil {
			return err
		}
		found := false
		if rows.Next() {
			found = true
			if err := rows.Scan(&rawText, &action, &actorVal, &outcomeVal); err != nil {
				rows.Close()
				return err
			}
		} else if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		if !found {
			return ErrNotFound
		}
		if err := tx.Exec(
			`UPDATE events SET deleted_at = ? WHERE id = ? AND deleted_at IS NULL`,
			now, id); err != nil {
			return err
		}
		if n, err := tx.Changes(); err == nil && n == 0 {
			return ErrNotFound
		}
		// Keep the index clean (D-5): the 'delete' command form was verified
		// empirically 2026-12-20 (probe 1): the naive column-list form fails
		// with a datatype mismatch; the table-name form works.
		if err := tx.Exec(
			`INSERT INTO events_fts(events_fts, rowid, raw_text, action, actor, outcome)
			 VALUES('delete', ?, ?, ?, ?, ?)`,
			id, rawText, action, anyText(actorVal), anyText(outcomeVal)); err != nil {
			return err
		}
		return s.auditTx(tx, "event.tombstone", eventTarget(id), map[string]any{"deleted_at": now})
	})
}
