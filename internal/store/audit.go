package store

import (
	"encoding/json"
	"fmt"

	"chronicle/internal/sqlite"
)

// AuditEntry is one append-only audit_log row. The audit log is the
// milestone's tamper-evidence spine: rows are only ever inserted, never
// updated or deleted (enforced by test AuditLogAppendOnlyStatic in
// store_test.go (TestAuditLogAppendOnlyStatic), which fails if any
// source file contains an UPDATE or
// DELETE against audit_log).
type AuditEntry struct {
	ID         int64  `json:"id"`
	At         string `json:"at"`
	Actor      string `json:"actor"`
	Action     string `json:"action"`
	Target     string `json:"target"`
	DetailJSON string `json:"detail_json"`
}

// AppendAudit records an audit row outside a caller transaction. It honours
// read-only mode (ErrReadOnly) like every other write.
func (s *Store) AppendAudit(action, target string, detail any) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return s.appendAuditLocked(action, target, detail)
}

func (s *Store) appendAuditLocked(action, target string, detail any) error {
	if err := s.guardWrite(); err != nil {
		return err
	}
	return s.db.Transaction(func(tx *sqlite.DB) error {
		return s.auditTx(tx, action, target, detail)
	})
}

// auditTx inserts one audit row using the store's configured actor and
// clock. detail is marshalled to JSON; nil becomes {}.
func (s *Store) auditTx(tx *sqlite.DB, action, target string, detail any) error {
	dj, err := marshalDetail(detail)
	if err != nil {
		return err
	}
	return tx.Exec(
		`INSERT INTO audit_log (at, actor, action, target, detail_json) VALUES (?, ?, ?, ?, ?)`,
		s.ts(), s.actor, action, target, dj)
}

func marshalDetail(detail any) (string, error) {
	if detail == nil {
		return "{}", nil
	}
	switch d := detail.(type) {
	case string:
		// Allow pre-marshalled JSON strings; validate they parse.
		var js json.RawMessage
		if err := json.Unmarshal([]byte(d), &js); err != nil {
			return "", fmt.Errorf("audit: detail string is not valid JSON: %w", err)
		}
		return d, nil
	default:
		b, err := json.Marshal(d)
		if err != nil {
			return "", fmt.Errorf("audit: marshal detail: %w", err)
		}
		return string(b), nil
	}
}

// ListAudit returns audit rows ordered by id (insertion order). limit <= 0
// means no limit.
func (s *Store) ListAudit(limit int) ([]AuditEntry, error) {
	q := "SELECT id, at, actor, action, target, detail_json FROM audit_log"
	if limit > 0 {
		q += fmt.Sprintf(" ORDER BY id LIMIT %d", limit)
	} else {
		q += " ORDER BY id"
	}
	rows, err := s.db.Query(q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.ID, &e.At, &e.Actor, &e.Action, &e.Target, &e.DetailJSON); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
