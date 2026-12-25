package store

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"

	"chronicle/internal/correlate"
	"chronicle/internal/sqlite"
)

// CorrelationRow is a persisted correlation decoded for read paths. Sources
// and Alternatives are always non-nil (empty collections serialise as [] in
// the API envelope — C05 F3 lesson).
type CorrelationRow struct {
	ID           int64
	CaseID       int64
	SubjectA     string
	SubjectB     string
	Metric       string
	Value        float64
	Confidence   string
	Sources      []correlate.SourceRef
	Alternatives []string
	ComputedAt   string
}

// findingTitlePrefix marks findings derived by the correlation engine so a
// recompute can soft-delete its own previous derivations without touching
// analyst-created findings (plan §4: findings are derived at compute time).
//
// Oracle F7 (accepted + documented): "correlation: " is a RESERVED title
// namespace. Today the C06 engine is the only writer of the findings table,
// so no analyst row can collide with the prefix. When an analyst findings
// endpoint lands (C07+), it MUST either reject titles starting with the
// prefix, or the recompute soft-delete must move to an explicit origin column.
const findingTitlePrefix = "correlation: "

// validMetric whitelists the metric strings the C06 engine can emit
// (Oracle review F2: fail-closed — unknown metrics are rejected here rather
// than silently accepted; ConfidenceFor's unknown-metric fallback must never
// be reachable through the store API).
var validMetric = map[string]bool{
	correlate.MetricCooccurrence:      true,
	correlate.MetricTemporalProximity: true,
	correlate.MetricActorActionRepeat: true,
}
var validConfidence = map[string]bool{
	correlate.ConfidenceLow:    true,
	correlate.ConfidenceMedium: true,
	correlate.ConfidenceHigh:   true,
}

// validateCorrelationRow enforces the C06 acceptance contract fail-closed
// BEFORE any write: non-empty subjects/metric, finite non-negative value,
// known confidence, >=1 evidence source, >=1 benign alternative.
func validateCorrelationRow(idx int, r correlate.Row) error {
	bad := func(what string) error {
		return fmt.Errorf("%w: correlation %d: %s must be non-empty", ErrInvalid, idx, what)
	}
	if strings.TrimSpace(r.SubjectA) == "" {
		return bad("subject_a")
	}
	if strings.TrimSpace(r.SubjectB) == "" {
		return bad("subject_b")
	}
	if !validMetric[r.Metric] {
		return fmt.Errorf("%w: correlation %d: metric %q not one of the C06 metric set", ErrInvalid, idx, r.Metric)
	}
	if math.IsNaN(r.Value) || math.IsInf(r.Value, 0) || r.Value < 0 {
		return fmt.Errorf("%w: correlation %d: value must be finite and >= 0", ErrInvalid, idx)
	}
	if !validConfidence[r.Confidence] {
		return fmt.Errorf("%w: correlation %d: confidence %q not in low|medium|high", ErrInvalid, idx, r.Confidence)
	}
	if expected, _ := correlate.ConfidenceFor(r.Metric, r.Value); r.Confidence != expected {
		return fmt.Errorf("%w: correlation %d: confidence %q disagrees with the pure rule for metric %q value %v (expected %q)", ErrInvalid, idx, r.Confidence, r.Metric, r.Value, expected)
	}
	if len(r.Sources) == 0 {
		return fmt.Errorf("%w: correlation %d: sources must carry >= 1 evidence pointer (C06 acceptance)", ErrInvalid, idx)
	}
	if len(r.Alternatives) == 0 {
		return fmt.Errorf("%w: correlation %d: alternatives must carry >= 1 benign explanation (C06 acceptance)", ErrInvalid, idx)
	}
	for i, alt := range r.Alternatives {
		if strings.TrimSpace(alt) == "" {
			return fmt.Errorf("%w: correlation %d: alternative %d is blank", ErrInvalid, idx, i)
		}
	}
	return nil
}

// ReplaceCorrelations recomputes the derived correlation set for a case:
// it deletes the case's previous correlation rows and inserts rows in the
// given order (the engine guarantees deterministic order). It also derives
// one soft-deletable finding per high-confidence row (plan §4) and appends
// one audit row. All writes happen in a single transaction under writeMu
// (C04 M2/M3 discipline: LastInsertRowID/Changes are connection-global).
//
// DELETE here replaces *derived* data only; evidence rows (events, originals)
// are never touched. The audit log stays append-only.
func (s *Store) ReplaceCorrelations(caseID int64, rows []correlate.Row) error {
	if caseID <= 0 {
		return fmt.Errorf("%w: case_id must be positive", ErrInvalid)
	}
	seen := make(map[string]int, len(rows))
	for i, r := range rows {
		if err := validateCorrelationRow(i, r); err != nil {
			return err
		}
		// Oracle F2: the engine emits at most one row per (metric, subject pair),
		// so duplicates mean a buggy direct caller; reject them fail-closed.
		key := fmt.Sprintf("%q|%q|%q", r.Metric, r.SubjectA, r.SubjectB)
		if j, dup := seen[key]; dup {
			return fmt.Errorf("%w: duplicate correlation (%s, %s, %s) at rows %d and %d", ErrInvalid, r.Metric, r.SubjectA, r.SubjectB, j, i)
		}
		seen[key] = i
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.guardWrite(); err != nil {
		return err
	}
	return s.db.Transaction(func(tx *sqlite.DB) error {
		computedAt := s.ts()
		if err := tx.Exec(`DELETE FROM correlations WHERE case_id = ?`, caseID); err != nil {
			return err
		}
		// C10 perf: batch the inserts. A per-row tx.Exec re-prepared the
		// statement once per row (165,506 prepares at n=100k, ~20 s of the
		// 30 s correlation budget); multi-row VALUES chunks amortize the
		// prepare. corrChunk keeps 9*corrChunk parameters under the
		// conservative SQLITE_MAX_VARIABLE_NUMBER floor (999) on every
		// SQLite version, so the chunking stays portable.
		const corrChunk = 100
		for start := 0; start < len(rows); start += corrChunk {
			end := start + corrChunk
			if end > len(rows) {
				end = len(rows)
			}
			values := make([]string, 0, end-start)
			args := make([]any, 0, (end-start)*9)
			for i := start; i < end; i++ {
				r := rows[i]
				sj, err := marshalJSONNonNil(r.Sources)
				if err != nil {
					return fmt.Errorf("correlation %d sources: %w", i, err)
				}
				aj, err := marshalJSONNonNil(r.Alternatives)
				if err != nil {
					return fmt.Errorf("correlation %d alternatives: %w", i, err)
				}
				values = append(values, "(?, ?, ?, ?, ?, ?, ?, ?, ?)")
				args = append(args, caseID, r.SubjectA, r.SubjectB, r.Metric,
					r.Value, r.Confidence, sj, aj, computedAt)
			}
			query := `INSERT INTO correlations
                 (case_id, subject_a, subject_b, metric, value, confidence,
                  sources_json, alternatives_json, computed_at)
                 VALUES ` + strings.Join(values, ", ")
			if err := tx.Exec(query, args...); err != nil {
				return err
			}
		}
		// Derived findings: soft-delete this run's previous derivations, then
		// insert one finding per high-confidence correlation row, in the
		// engine's deterministic order.
		if err := tx.Exec(
			`UPDATE findings SET deleted_at = ?
			  WHERE case_id = ? AND title LIKE ? AND deleted_at IS NULL`,
			computedAt, caseID, findingTitlePrefix+"%"); err != nil {
			return err
		}
		// C10 perf: batch derived-finding inserts (findChunk rows per
		// statement, 5 params each) with the same discipline as the
		// correlations VALUES batch above. Chunks flush in engine order, so
		// the findings table contents are identical to the old per-row loop.
		const findChunk = 100
		fvals := make([]string, 0, findChunk)
		fargs := make([]any, 0, findChunk*5)
		flushFindings := func() error {
			if len(fvals) == 0 {
				return nil
			}
			query := "INSERT INTO findings (case_id, title, detail, confidence, created_at, deleted_at) VALUES " +
				strings.Join(fvals, ", ")
			if err := tx.Exec(query, fargs...); err != nil {
				return err
			}
			fvals = fvals[:0]
			fargs = fargs[:0]
			return nil
		}
		for _, r := range rows {
			if r.Confidence != correlate.ConfidenceHigh {
				continue
			}
			title := findingTitlePrefix + r.Metric + " " + r.SubjectA + " / " + r.SubjectB
			detail := fmt.Sprintf(
				"derived from C06 correlation engine: %s value %s, confidence high; %d evidence source pointer(s); %d benign alternative(s)",
				r.Metric, formatCount(r.Value), len(r.Sources), len(r.Alternatives))
			fvals = append(fvals, "(?, ?, ?, ?, ?, NULL)")
			fargs = append(fargs, caseID, title, detail, r.Confidence, computedAt)
			if len(fvals) == findChunk {
				if err := flushFindings(); err != nil {
					return err
				}
			}
		}
		if err := flushFindings(); err != nil {
			return err
		}
		return s.auditTx(tx, "correlations.compute", fmt.Sprintf("case:%d", caseID),
			map[string]any{"count": len(rows)})
	})
}

// formatCount renders a count-like float without an exponent for messages.
func formatCount(v float64) string {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return "0"
	}
	return fmt.Sprintf("%g", v)
}

// marshalJSONNonNil marshals v, mapping a nil/empty slice to "[]" so the
// persisted JSON is never null (C05 F3 lesson applied at rest).
func marshalJSONNonNil(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	if string(b) == "null" {
		return "[]", nil
	}
	return string(b), nil
}

// decodeJSONNonNil unmarshals a JSON array into out, treating "null" and
// empty input as an empty (non-nil) slice. Malformed stored JSON is an
// error — fail closed rather than silently dropping evidence.
func decodeJSONNonNil(s string, out any) error {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	return json.Unmarshal([]byte(trimmed), out)
}

// ListCorrelations returns the case's correlation rows in deterministic
// order (metric, subject_a, subject_b, id). The result slice is non-nil.
func (s *Store) ListCorrelations(caseID int64) ([]CorrelationRow, error) {
	if caseID <= 0 {
		return nil, fmt.Errorf("%w: case_id must be positive", ErrInvalid)
	}
	rows, err := s.db.Query(
		`SELECT id, case_id, subject_a, subject_b, metric, value, confidence,
		        sources_json, alternatives_json, computed_at
		 FROM correlations
		 WHERE case_id = ?
		 ORDER BY metric, subject_a, subject_b, id`, caseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]CorrelationRow, 0)
	for rows.Next() {
		var c CorrelationRow
		var sj, aj string
		if err := rows.Scan(&c.ID, &c.CaseID, &c.SubjectA, &c.SubjectB, &c.Metric,
			&c.Value, &c.Confidence, &sj, &aj, &c.ComputedAt); err != nil {
			return nil, err
		}
		c.Sources = make([]correlate.SourceRef, 0)
		c.Alternatives = make([]string, 0)
		if err := decodeJSONNonNil(sj, &c.Sources); err != nil {
			return nil, fmt.Errorf("correlation %d: sources_json: %w", c.ID, err)
		}
		if err := decodeJSONNonNil(aj, &c.Alternatives); err != nil {
			return nil, fmt.Errorf("correlation %d: alternatives_json: %w", c.ID, err)
		}
		if err := validateCorrelationRow(int(c.ID), correlate.Row{
			SubjectA: c.SubjectA, SubjectB: c.SubjectB, Metric: c.Metric,
			Value: c.Value, Confidence: c.Confidence,
			Sources: c.Sources, Alternatives: c.Alternatives,
		}); err != nil {
			return nil, fmt.Errorf("stored correlation %d failed re-validation: %w", c.ID, err)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// CorrelationInput gathers the compute input for a case: every LIVE event
// (deleted_at IS NULL) with case_id = caseID, ordered by (occurred_at, id),
// plus their entity links. Tombstoned events are excluded here so the engine
// never sees them (C05 join-back discipline).
func (s *Store) CorrelationInput(caseID int64) ([]correlate.Event, error) {
	if caseID <= 0 {
		return nil, fmt.Errorf("%w: case_id must be positive", ErrInvalid)
	}
	rows, err := s.db.Query(
		`SELECT e.id, e.occurred_at, e.kind, e.actor, e.action, e.outcome
		 FROM events e
		 WHERE e.case_id = ? AND e.deleted_at IS NULL
		 ORDER BY e.occurred_at, e.id`, caseID)
	if err != nil {
		return nil, err
	}
	events := make([]correlate.Event, 0)
	index := make(map[int64]int)
	for rows.Next() {
		var (
			ev      correlate.Event
			kind    string
			actor   string
			action  string
			outcome string
		)
		if err := rows.Scan(&ev.ID, &ev.OccurredAt, &kind, &actor, &action, &outcome); err != nil {
			rows.Close()
			return nil, err
		}
		ev.Kind = kind
		ev.Actor = actor
		ev.Action = action
		ev.Outcome = outcome
		index[ev.ID] = len(events)
		events = append(events, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(events) == 0 {
		return events, nil
	}
	erows, err := s.db.Query(
		`SELECT ee.event_id, en.type, en.name, ee.role
		 FROM event_entities ee
		 JOIN entities en ON en.id = ee.entity_id
		 JOIN events e ON e.id = ee.event_id
		 WHERE e.case_id = ? AND e.deleted_at IS NULL
		 ORDER BY ee.event_id, en.type, en.name`, caseID)
	if err != nil {
		return nil, err
	}
	defer erows.Close()
	for erows.Next() {
		var (
			eventID int64
			typ     string
			name    string
			role    string
		)
		if err := erows.Scan(&eventID, &typ, &name, &role); err != nil {
			return nil, err
		}
		i, ok := index[eventID]
		if !ok {
			continue // event filtered out (defensive; query already excludes)
		}
		events[i].Entities = append(events[i].Entities, correlate.EntityRef{
			Type: typ, Name: name, Role: role,
		})
	}
	if err := erows.Err(); err != nil {
		return nil, err
	}
	return events, nil
}

// ListFindings returns the case's LIVE derived+analyst findings ordered by id.
func (s *Store) ListFindings(caseID int64) ([]FindingRow, error) {
	if caseID <= 0 {
		return nil, fmt.Errorf("%w: case_id must be positive", ErrInvalid)
	}
	rows, err := s.db.Query(
		`SELECT id, case_id, title, detail, confidence, created_at
		 FROM findings
		 WHERE case_id = ? AND deleted_at IS NULL
		 ORDER BY id`, caseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]FindingRow, 0)
	for rows.Next() {
		var f FindingRow
		if err := rows.Scan(&f.ID, &f.CaseID, &f.Title, &f.Detail, &f.Confidence, &f.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// FindingRow is a live findings-table row for read paths.
type FindingRow struct {
	ID         int64
	CaseID     int64
	Title      string
	Detail     string
	Confidence string
	CreatedAt  string
}
