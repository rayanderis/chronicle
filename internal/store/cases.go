package store

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"chronicle/internal/sqlite"
)

// Case statuses (plan §4). 'readonly' freezes a case's evidence set for
// review; it is a case-level flag, distinct from the store-level read-only
// mode (which is enforced at the SQLite handle level).
const (
	StatusOpen     = "open"
	StatusClosed   = "closed"
	StatusReadonly = "readonly"
)

// Case is a row of the cases table. DeletedAt is a tombstone: cases are
// never hard-deleted (plan D-5).
type Case struct {
	ID        int64   `json:"id"`
	Title     string  `json:"title"`
	Status    string  `json:"status"`
	OpenedAt  string  `json:"opened_at"`
	ClosedAt  *string `json:"closed_at"`
	Summary   string  `json:"summary"`
	CreatedAt string  `json:"created_at"`
	UpdatedAt string  `json:"updated_at"`
	DeletedAt *string `json:"deleted_at"`
}

// ErrNotFound is returned when a case or note id does not exist, or exists
// only as a tombstone and the caller did not request tombstones.
var ErrNotFound = errors.New("chronicle: not found")

func validStatus(s string) bool {
	switch s {
	case StatusOpen, StatusClosed, StatusReadonly:
		return true
	}
	return false
}

// CreateCase inserts a new case (status 'open') and appends its audit row
// in the same transaction. Title must be non-empty after trimming.
func (s *Store) CreateCase(title, summary string) (Case, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.guardWrite(); err != nil {
		return Case{}, err
	}
	title = strings.TrimSpace(title)
	if title == "" {
		return Case{}, fmt.Errorf("%w: case title is required", ErrInvalid)
	}
	now := s.ts()
	var id int64
	if err := s.db.Transaction(func(tx *sqlite.DB) error {
		if err := tx.Exec(
			`INSERT INTO cases (title, status, opened_at, summary, created_at, updated_at)
			 VALUES (?, 'open', ?, ?, ?, ?)`,
			title, now, summary, now, now); err != nil {
			return err
		}
		id2, err := tx.LastInsertRowID()
		if err != nil {
			return err
		}
		id = id2
		return s.auditTx(tx, "case.create", caseTarget(id),
			map[string]any{"title": title, "summary": summary, "status": StatusOpen})
	}); err != nil {
		return Case{}, err
	}
	return s.GetCase(id, false)
}

// GetCase returns one case. Tombstoned cases are returned only when
// includeDeleted is true.
func (s *Store) GetCase(id int64, includeDeleted bool) (Case, error) {
	q := `SELECT id, title, status, opened_at, closed_at, summary, created_at, updated_at, deleted_at
	      FROM cases WHERE id = ?`
	if !includeDeleted {
		q += " AND deleted_at IS NULL"
	}
	rows, err := s.db.Query(q, id)
	if err != nil {
		return Case{}, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return Case{}, err
		}
		return Case{}, ErrNotFound
	}
	return scanCase(rows)
}

// ListCases returns cases ordered by id. Tombstoned cases are included only
// when includeDeleted is true.
func (s *Store) ListCases(includeDeleted bool) ([]Case, error) {
	q := `SELECT id, title, status, opened_at, closed_at, summary, created_at, updated_at, deleted_at
	      FROM cases`
	if !includeDeleted {
		q += " WHERE deleted_at IS NULL"
	}
	q += " ORDER BY id"
	rows, err := s.db.Query(q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Case
	for rows.Next() {
		c, err := scanCase(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CaseUpdate carries the mutable fields of a case. Nil pointers leave the
// field unchanged; Status must be one of open|closed|readonly when set.
type CaseUpdate struct {
	Title   *string
	Summary *string
	Status  *string
}

// UpdateCase applies a partial update, bumps updated_at, maintains
// closed_at on open/closed transitions, and appends an audit row with
// before/after detail — all in one transaction.
func (s *Store) UpdateCase(id int64, u CaseUpdate) (Case, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.guardWrite(); err != nil {
		return Case{}, err
	}
	if u.Status != nil && !validStatus(*u.Status) {
		return Case{}, fmt.Errorf("%w: invalid case status: %s", ErrInvalid, *u.Status)
	}
	if u.Title != nil && strings.TrimSpace(*u.Title) == "" {
		return Case{}, fmt.Errorf("%w: case title is required", ErrInvalid)
	}
	now := s.ts()
	var (
		before Case
		after  Case
	)
	err := s.db.Transaction(func(tx *sqlite.DB) error {
		var err error
		before, err = getCaseTx(tx, id, false)
		if err != nil {
			return err
		}
		title := before.Title
		summary := before.Summary
		status := before.Status
		closedAt := before.ClosedAt
		if u.Title != nil {
			title = strings.TrimSpace(*u.Title)
		}
		if u.Summary != nil {
			summary = *u.Summary
		}
		if u.Status != nil {
			status = *u.Status
			switch status {
			case StatusClosed:
				closedAt = &now
			case StatusOpen:
				closedAt = nil
			}
		}
		if err := tx.Exec(
			`UPDATE cases SET title = ?, summary = ?, status = ?, closed_at = ?, updated_at = ?
			 WHERE id = ? AND deleted_at IS NULL`,
			title, summary, status, nullableString(closedAt), now, id); err != nil {
			return err
		}
		return s.auditTx(tx, "case.update", caseTarget(id), map[string]any{
			"before": caseAuditView(before),
			"after":  caseAuditView(structFields(title, summary, status, closedAt)),
		})
	})
	if err != nil {
		return Case{}, err
	}
	after, err = s.GetCase(id, false)
	return after, err
}

// DeleteCase soft-deletes a case (tombstone). The row is never removed;
// read paths filter deleted_at IS NULL.
func (s *Store) DeleteCase(id int64) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.guardWrite(); err != nil {
		return err
	}
	now := s.ts()
	return s.db.Transaction(func(tx *sqlite.DB) error {
		if _, err := getCaseTx(tx, id, false); err != nil {
			return err
		}
		if err := tx.Exec(
			"UPDATE cases SET deleted_at = ?, updated_at = ? WHERE id = ? AND deleted_at IS NULL",
			now, now, id); err != nil {
			return err
		}
		if n, err := tx.Changes(); err == nil && n == 0 {
			return ErrNotFound
		}
		return s.auditTx(tx, "case.delete", caseTarget(id), map[string]any{"deleted_at": now})
	})
}

func caseTarget(id int64) string {
	return "case:" + strconv.FormatInt(id, 10)
}

func caseAuditView(c Case) map[string]any {
	return map[string]any{
		"id":        c.ID,
		"title":     c.Title,
		"status":    c.Status,
		"summary":   c.Summary,
		"closed_at": nullableString(c.ClosedAt),
	}
}

func structFields(title, summary, status string, closedAt *string) Case {
	return Case{Title: title, Summary: summary, Status: status, ClosedAt: closedAt}
}

func getCaseTx(tx *sqlite.DB, id int64, includeDeleted bool) (Case, error) {
	q := `SELECT id, title, status, opened_at, closed_at, summary, created_at, updated_at, deleted_at
	      FROM cases WHERE id = ?`
	if !includeDeleted {
		q += " AND deleted_at IS NULL"
	}
	rows, err := tx.Query(q, id)
	if err != nil {
		return Case{}, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return Case{}, err
		}
		return Case{}, ErrNotFound
	}
	return scanCase(rows)
}

func scanCase(rows *sqlite.Rows) (Case, error) {
	var (
		id        int64
		title     string
		status    string
		openedAt  string
		closedAt  any
		summary   string
		createdAt string
		updatedAt string
		deletedAt any
	)
	if err := rows.Scan(&id, &title, &status, &openedAt, &closedAt, &summary, &createdAt, &updatedAt, &deletedAt); err != nil {
		return Case{}, err
	}
	return Case{
		ID:        id,
		Title:     title,
		Status:    status,
		OpenedAt:  openedAt,
		ClosedAt:  anyStr(closedAt),
		Summary:   summary,
		CreatedAt: createdAt,
		UpdatedAt: updatedAt,
		DeletedAt: anyStr(deletedAt),
	}, nil
}

func nullableString(s *string) any {
	if s == nil {
		return nil
	}
	return *s
}
