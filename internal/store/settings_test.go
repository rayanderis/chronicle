package store

import (
	"errors"
	"path/filepath"
	"testing"
)

// C07: settings KV round-trip, validation, read-only mode, audit, and the
// global findings/notes index queries.

func TestSettingsRoundTrip(t *testing.T) {
	s := openRW(t)

	if _, ok, err := s.GetSetting("theme"); err != nil || ok {
		t.Fatalf("GetSetting(unset) = ok=%v err=%v, want false/nil", ok, err)
	}
	if err := s.SetSetting("theme", "dark"); err != nil {
		t.Fatalf("SetSetting: %v", err)
	}
	if v, ok, err := s.GetSetting("theme"); err != nil || !ok || v != "dark" {
		t.Fatalf("GetSetting after set = (%q, %v, %v), want (dark, true, nil)", v, ok, err)
	}
	// Upsert replaces rather than duplicates.
	if err := s.SetSetting("theme", "light"); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if v, ok, err := s.GetSetting("theme"); err != nil || !ok || v != "light" {
		t.Fatalf("GetSetting after upsert = (%q, %v, %v), want (light, true, nil)", v, ok, err)
	}
	if err := s.SetSetting("page_size", "250"); err != nil {
		t.Fatalf("SetSetting(page_size): %v", err)
	}
	m, err := s.ListSettings()
	if err != nil {
		t.Fatalf("ListSettings: %v", err)
	}
	if len(m) != 2 || m["theme"] != "light" || m["page_size"] != "250" {
		t.Fatalf("ListSettings = %v, want {theme:light, page_size:250}", m)
	}

	// Empty keys are rejected on both paths.
	if err := s.SetSetting("", "x"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("SetSetting(\"\") err = %v, want ErrInvalid", err)
	}
	if _, _, err := s.GetSetting(""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("GetSetting(\"\") err = %v, want ErrInvalid", err)
	}
}

func TestSettingsAuditAppended(t *testing.T) {
	s := openRW(t)
	if err := s.SetSetting("theme", "dark"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSetting("theme", "light"); err != nil {
		t.Fatal(err)
	}
	entries, err := s.ListAudit(50)
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	n := 0
	for _, e := range entries {
		if e.Action == "settings.set" && e.Target == "settings:theme" {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("settings.set audit entries = %d, want 2 (entries=%+v)", n, entries)
	}
}

func TestSettingsReadOnlyMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ro.db")
	seed, err := Open(Options{Path: path, Now: fixedNow})
	if err != nil {
		t.Fatalf("seed open: %v", err)
	}
	if err := seed.SetSetting("theme", "dark"); err != nil {
		t.Fatalf("seed SetSetting: %v", err)
	}
	if err := seed.Close(); err != nil {
		t.Fatal(err)
	}

	ro, err := Open(Options{Path: path, ReadOnly: true, Now: fixedNow})
	if err != nil {
		t.Fatalf("ro open: %v", err)
	}
	defer ro.Close()

	if err := ro.SetSetting("theme", "light"); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("RO SetSetting err = %v, want ErrReadOnly", err)
	}
	// Reads still work in read-only mode.
	if v, ok, err := ro.GetSetting("theme"); err != nil || !ok || v != "dark" {
		t.Fatalf("RO GetSetting = (%q, %v, %v), want (dark, true, nil)", v, ok, err)
	}
}

func TestListAllFindingsAndNotes(t *testing.T) {
	s := openRW(t)

	c1, err := s.CreateCase("alpha", "first")
	if err != nil {
		t.Fatal(err)
	}
	c2, err := s.CreateCase("beta", "second")
	if err != nil {
		t.Fatal(err)
	}

	// Findings are normally produced by the correlation engine; seed directly
	// here to exercise the cross-case index query and its ordering.
	seed := func(caseID int64, title, conf, at string) {
		t.Helper()
		if err := s.db.Exec(`INSERT INTO findings (case_id, title, detail, confidence, created_at, deleted_at)
			VALUES (?, ?, ?, ?, ?, NULL)`, caseID, title, "detail", conf, at); err != nil {
			t.Fatalf("seed finding %s: %v", title, err)
		}
	}
	seed(c1.ID, "old finding", "low", "2026-01-01T00:00:00Z")
	seed(c2.ID, "new finding", "high", "2026-06-01T00:00:00Z")
	// A soft-deleted finding must never appear.
	if err := s.db.Exec(`INSERT INTO findings (case_id, title, detail, confidence, created_at, deleted_at)
		VALUES (?, ?, ?, ?, ?, '2026-07-01T00:00:00Z')`, c1.ID, "deleted finding", "detail", "low", "2026-05-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}

	findings, err := s.ListAllFindings(0)
	if err != nil {
		t.Fatalf("ListAllFindings: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("ListAllFindings = %d rows, want 2 (soft-deleted excluded): %+v", len(findings), findings)
	}
	if findings[0].Title != "new finding" || findings[1].Title != "old finding" {
		t.Fatalf("findings not ordered newest-first: %+v", findings)
	}
	if findings[0].CaseID != c2.ID || findings[1].CaseID != c1.ID {
		t.Fatalf("findings carry wrong case ids: %+v", findings)
	}
	// Limit clamping: 0 means default; explicit small limit truncates.
	limited, err := s.ListAllFindings(1)
	if err != nil {
		t.Fatalf("ListAllFindings(1): %v", err)
	}
	if len(limited) != 1 {
		t.Fatalf("ListAllFindings(1) = %d rows, want 1", len(limited))
	}

	// Notes across cases.
	if _, err := s.CreateNote(c1.ID, "alice", "note one"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateNote(c2.ID, "bob", "note two"); err != nil {
		t.Fatal(err)
	}
	notes, err := s.ListAllNotes(0)
	if err != nil {
		t.Fatalf("ListAllNotes: %v", err)
	}
	if len(notes) != 2 {
		t.Fatalf("ListAllNotes = %d rows, want 2: %+v", len(notes), notes)
	}
	// Soft-deleted notes are excluded.
	if err := s.DeleteNote(notes[0].ID); err != nil {
		t.Fatal(err)
	}
	notes, err = s.ListAllNotes(0)
	if err != nil {
		t.Fatalf("ListAllNotes after delete: %v", err)
	}
	if len(notes) != 1 {
		t.Fatalf("ListAllNotes after soft delete = %d rows, want 1", len(notes))
	}
}
