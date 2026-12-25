package store

// C07 global (cross-case) read shapes backing the findings and notes index
// pages. These are read-only views over existing tables — no new schema.

// ListAllFindings returns live findings across all cases, newest first.
// limit <= 0 means 1000; values above 10000 are clamped.
func (s *Store) ListAllFindings(limit int) ([]FindingRow, error) {
	limit = clampLimit(limit)
	rows, err := s.db.Query(`SELECT id, case_id, title, detail, confidence, created_at
		FROM findings
		WHERE deleted_at IS NULL
		ORDER BY created_at DESC, id DESC
		LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FindingRow
	for rows.Next() {
		var f FindingRow
		if err := rows.Scan(&f.ID, &f.CaseID, &f.Title, &f.Detail, &f.Confidence, &f.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// ListAllNotes returns live notes across all cases, newest first.
// limit <= 0 means 1000; values above 10000 are clamped.
func (s *Store) ListAllNotes(limit int) ([]Note, error) {
	limit = clampLimit(limit)
	rows, err := s.db.Query(`SELECT id, case_id, author, body, created_at, edited_at, deleted_at
		FROM notes
		WHERE deleted_at IS NULL
		ORDER BY created_at DESC, id DESC
		LIMIT ?`, limit)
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

func clampLimit(limit int) int {
	if limit <= 0 {
		limit = 1000
	}
	if limit > 10000 {
		limit = 10000
	}
	return limit
}
