package store

// C03/C04 read helpers for event counts. Both count non-tombstoned rows
// only (soft-delete policy, plan D-6).

// CountEventsByCase counts events currently assigned to a case.
func (s *Store) CountEventsByCase(caseID int64) (int64, error) {
	r, err := s.db.Query(`SELECT COUNT(*) FROM events WHERE case_id = ? AND deleted_at IS NULL`, caseID)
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
