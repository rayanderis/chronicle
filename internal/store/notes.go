package store

import (
	"strconv"

	"chronicle/internal/sqlite"
)

// Note is a row of the notes table. Notes are soft-deleted (tombstone);
// every create/edit/delete is mirrored into note_history (append-only).
type Note struct {
	ID        int64   `json:"id"`
	CaseID    int64   `json:"case_id"`
	Author    string  `json:"author"`
	Body      string  `json:"body"`
	CreatedAt string  `json:"created_at"`
	EditedAt  *string `json:"edited_at"`
	DeletedAt *string `json:"deleted_at"`
}

// NoteHistoryEntry is one append-only note_history row.
type NoteHistoryEntry struct {
	ID        int64  `json:"id"`
	NoteID    int64  `json:"note_id"`
	Body      string `json:"body"`
	ChangedAt string `json:"changed_at"`
	Change    string `json:"change"` // create|edit|delete
}

func noteTarget(id int64) string { return "note:" + strconv.FormatInt(id, 10) }

// CreateNote appends a note to a live case, records note_history('create')
// and the audit row, all in one transaction.
func (s *Store) CreateNote(caseID int64, author, body string) (Note, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.guardWrite(); err != nil {
		return Note{}, err
	}
	if author == "" {
		author = s.actor
	}
	now := s.ts()
	var id int64
	err := s.db.Transaction(func(tx *sqlite.DB) error {
		// Foreign key enforcement already covers case existence, but a
		// tombstoned case must not receive new notes.
		var n int64
		rows, err := tx.Query("SELECT count(*) FROM cases WHERE id = ? AND deleted_at IS NULL", caseID)
		if err != nil {
			return err
		}
		defer rows.Close()
		if rows.Next() {
			if err := rows.Scan(&n); err != nil {
				return err
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		if err := tx.Exec(
			`INSERT INTO notes (case_id, author, body, created_at) VALUES (?, ?, ?, ?)`,
			caseID, author, body, now); err != nil {
			return err
		}
		id, err = tx.LastInsertRowID()
		if err != nil {
			return err
		}
		if err := tx.Exec(
			`INSERT INTO note_history (note_id, body, changed_at, change) VALUES (?, ?, ?, 'create')`,
			id, body, now); err != nil {
			return err
		}
		return s.auditTx(tx, "note.create", noteTarget(id),
			map[string]any{"case_id": caseID, "author": author, "body": body})
	})
	if err != nil {
		return Note{}, err
	}
	return s.GetNote(id, false)
}

// GetNote returns one note; tombstoned notes only when includeDeleted.
func (s *Store) GetNote(id int64, includeDeleted bool) (Note, error) {
	q := `SELECT id, case_id, author, body, created_at, edited_at, deleted_at FROM notes WHERE id = ?`
	if !includeDeleted {
		q += " AND deleted_at IS NULL"
	}
	rows, err := s.db.Query(q, id)
	if err != nil {
		return Note{}, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return Note{}, err
		}
		return Note{}, ErrNotFound
	}
	return scanNote(rows)
}

// ListNotes returns a case's notes ordered by id.
func (s *Store) ListNotes(caseID int64, includeDeleted bool) ([]Note, error) {
	q := `SELECT id, case_id, author, body, created_at, edited_at, deleted_at FROM notes WHERE case_id = ?`
	if !includeDeleted {
		q += " AND deleted_at IS NULL"
	}
	q += " ORDER BY id"
	rows, err := s.db.Query(q, caseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Note
	for rows.Next() {
		n, err := scanNote(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// UpdateNote replaces a note body, stamps edited_at, appends
// note_history('edit') and the audit row atomically.
func (s *Store) UpdateNote(id int64, body string) (Note, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.guardWrite(); err != nil {
		return Note{}, err
	}
	now := s.ts()
	var oldBody string
	err := s.db.Transaction(func(tx *sqlite.DB) error {
		var n Note
		var err error
		n, err = getNoteTx(tx, id, false)
		if err != nil {
			return err
		}
		oldBody = n.Body
		if err := tx.Exec(
			"UPDATE notes SET body = ?, edited_at = ? WHERE id = ? AND deleted_at IS NULL",
			body, now, id); err != nil {
			return err
		}
		if err := tx.Exec(
			`INSERT INTO note_history (note_id, body, changed_at, change) VALUES (?, ?, ?, 'edit')`,
			id, body, now); err != nil {
			return err
		}
		return s.auditTx(tx, "note.update", noteTarget(id),
			map[string]any{"note_id": id, "from": oldBody, "to": body})
	})
	if err != nil {
		return Note{}, err
	}
	return s.GetNote(id, false)
}

// DeleteNote tombstones a note (never removes the row), records
// note_history('delete') and the audit row atomically.
func (s *Store) DeleteNote(id int64) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.guardWrite(); err != nil {
		return err
	}
	now := s.ts()
	return s.db.Transaction(func(tx *sqlite.DB) error {
		if _, err := getNoteTx(tx, id, false); err != nil {
			return err
		}
		if err := tx.Exec(
			"UPDATE notes SET deleted_at = ? WHERE id = ? AND deleted_at IS NULL", now, id); err != nil {
			return err
		}
		if err := tx.Exec(
			`INSERT INTO note_history (note_id, body, changed_at, change) VALUES (?, '', ?, 'delete')`,
			id, now); err != nil {
			return err
		}
		return s.auditTx(tx, "note.delete", noteTarget(id), map[string]any{"note_id": id, "deleted_at": now})
	})
}

// NoteHistory returns the full append-only history of one note.
func (s *Store) NoteHistory(noteID int64) ([]NoteHistoryEntry, error) {
	rows, err := s.db.Query(
		`SELECT id, note_id, body, changed_at, change FROM note_history WHERE note_id = ? ORDER BY id`, noteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NoteHistoryEntry
	for rows.Next() {
		var e NoteHistoryEntry
		var id, noteID int64
		var body, changedAt, change string
		if err := rows.Scan(&id, &noteID, &body, &changedAt, &change); err != nil {
			return nil, err
		}
		e = NoteHistoryEntry{ID: id, NoteID: noteID, Body: body, ChangedAt: changedAt, Change: change}
		out = append(out, e)
	}
	return out, rows.Err()
}

func getNoteTx(tx *sqlite.DB, id int64, includeDeleted bool) (Note, error) {
	q := `SELECT id, case_id, author, body, created_at, edited_at, deleted_at FROM notes WHERE id = ?`
	if !includeDeleted {
		q += " AND deleted_at IS NULL"
	}
	rows, err := tx.Query(q, id)
	if err != nil {
		return Note{}, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return Note{}, err
		}
		return Note{}, ErrNotFound
	}
	return scanNote(rows)
}

func scanNote(rows *sqlite.Rows) (Note, error) {
	var (
		id, caseID        int64
		author, body      string
		createdAt         string
		editedAt, deleted any
	)
	if err := rows.Scan(&id, &caseID, &author, &body, &createdAt, &editedAt, &deleted); err != nil {
		return Note{}, err
	}
	return Note{
		ID: id, CaseID: caseID, Author: author, Body: body,
		CreatedAt: createdAt, EditedAt: anyStr(editedAt), DeletedAt: anyStr(deleted),
	}, nil
}
