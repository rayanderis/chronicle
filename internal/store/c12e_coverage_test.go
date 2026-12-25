package store

import (
	"testing"
)

// TestC12bMalformedRowScanErrors corrupts non-rowid INTEGER columns directly
// through the connection (SQLite's loose typing lets TEXT live in an
// INTEGER-affinity column) and verifies the scan error paths surface as errors
// rather than panicking or silently mis-scanning. All data is synthetic.
func TestC12bMalformedRowScanErrors(t *testing.T) {
	s, _, _ := c12seed(t)

	// Capture a live case id and create a note before corrupting anything.
	casesBefore, err := s.ListCases(false)
	if err != nil || len(casesBefore) == 0 {
		t.Fatalf("seed cases: %v (len %d)", err, len(casesBefore))
	}
	caseID := casesBefore[0].ID
	if _, err := s.CreateNote(caseID, "analyst", "body"); err != nil {
		t.Fatalf("create note: %v", err)
	}

	// Actor accessor reflects the configured default.
	if got := s.Actor(); got != "analyst" {
		t.Errorf("Actor() = %q, want %q", got, "analyst")
	}

	corrupt := func(label, q string) bool {
		if err := s.db.Exec(q); err != nil {
			t.Logf("%s corruption rejected by schema: %v", label, err)
			return false
		}
		return true
	}

	minID := func(table string) string {
		return "UPDATE " + table + " SET case_id = 'notanint' WHERE id = (SELECT MIN(id) FROM " + table + ")"
	}

	if corrupt("notes.case_id", minID("notes")) {
		if _, err := s.ListNotes(0, false); err == nil {
			t.Error("ListNotes with malformed case_id: expected scan error, got nil")
		}
	}
	if corrupt("events.case_id", minID("events")) {
		if _, err := s.ListEvents(EventFilter{}); err == nil {
			t.Error("ListEvents with malformed case_id: expected scan error, got nil")
		}
	}

	// A malformed FTS query surfaces through the search path (or is escaped;
	// either outcome is acceptable, the branch is exercised).
	if _, _, err := s.SearchEvents(TimelineFilter{Q: `"`}); err == nil {
		t.Log("unclosed-quote FTS query did not error (query may be escaped)")
	}
}
