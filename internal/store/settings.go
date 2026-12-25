package store

import (
	"chronicle/internal/sqlite"
	"fmt"
)

// C07 (D-2): the settings table is a small KV store for UI preferences
// (theme, timeline page size). Keys are validated by the web layer; the
// store layer only enforces non-empty keys, read-only mode, and audit.

// GetSetting returns the value stored under key. The boolean is false when
// the key has never been set — callers apply their own defaults.
func (s *Store) GetSetting(key string) (string, bool, error) {
	if key == "" {
		return "", false, fmt.Errorf("%w: setting key is required", ErrInvalid)
	}
	rows, err := s.db.Query(`SELECT v FROM settings WHERE k = ?`, key)
	if err != nil {
		return "", false, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return "", false, err
		}
		return "", false, nil
	}
	var v string
	if err := rows.Scan(&v); err != nil {
		return "", false, err
	}
	return v, true, nil
}

// SetSetting upserts a setting and appends an audit entry. The audit row
// records the KEY only; preference values are deliberately not audited as
// content (they are not evidence).
func (s *Store) SetSetting(key, value string) error {
	if key == "" {
		return fmt.Errorf("%w: setting key is required", ErrInvalid)
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.guardWrite(); err != nil {
		return err
	}
	return s.db.Transaction(func(tx *sqlite.DB) error {
		if err := tx.Exec(`INSERT INTO settings (k, v) VALUES (?, ?)
		       ON CONFLICT(k) DO UPDATE SET v = excluded.v`, key, value); err != nil {
			return fmt.Errorf("set setting %q: %w", key, err)
		}
		return s.auditTx(tx, "settings.set", "settings:"+key, nil)
	})
}

// ListSettings returns all settings ordered by key.
func (s *Store) ListSettings() (map[string]string, error) {
	rows, err := s.db.Query(`SELECT k, v FROM settings ORDER BY k`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}
