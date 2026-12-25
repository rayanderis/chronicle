package store

import (
	"strings"
	"testing"
)

// TestC12bClosedStoreErrorPaths exercises the error branches that a live
// database never produces: every exported method called after Close must
// surface the wrapper's "sqlite: connection closed" error rather than panic.
// Synthetic data only; the store is a temp-file DB owned by this test.
func TestC12bClosedStoreErrorPaths(t *testing.T) {
	s, caseID, bid := c12seed(t)
	if err := s.Close(); err != nil {
		t.Fatalf("close seeded store: %v", err)
	}

	checks := []struct {
		name string
		fn   func() error
	}{
		// cases
		{"GetCase", func() error { _, err := s.GetCase(caseID, false); return err }},
		{"ListCases", func() error { _, err := s.ListCases(false); return err }},
		{"CreateCase", func() error { _, err := s.CreateCase("closed-case", "summary"); return err }},
		{"UpdateCase", func() error { _, err := s.UpdateCase(caseID, CaseUpdate{}); return err }},
		{"DeleteCase", func() error { return s.DeleteCase(caseID) }},
		// events / entities
		{"GetEvent", func() error { _, err := s.GetEvent(1); return err }},
		{"ListEvents", func() error { _, err := s.ListEvents(EventFilter{}); return err }},
		{"ListEventsByCase", func() error { _, err := s.ListEventsByCase(caseID, 0); return err }},
		{"CountEventsByCase", func() error { _, err := s.CountEventsByCase(caseID); return err }},
		{"ListEntities", func() error { _, err := s.ListEntities(nil, 0); return err }},
		{"ListEntitiesForCase", func() error { _, err := s.ListEntitiesForCase(caseID, 0); return err }},
		{"ListEventEntities", func() error { _, err := s.ListEventEntities(1); return err }},
		{"ListEntitiesWithCounts", func() error { _, err := s.ListEntitiesWithCounts(0); return err }},
		{"UpsertEntities", func() error {
			return s.UpsertEntities(nil, nil, 0, []EntityRef{{Type: "account", Name: "closed"}}, "2026-01-01T00:00:00Z")
		}},
		{"TombstoneEvent", func() error { return s.TombstoneEvent(1) }},
		// imports
		{"BeginBatch", func() error { _, err := s.BeginBatch("json", "/synthetic/in.json", "deadbeef", 1); return err }},
		{"FinishBatch", func() error { return s.FinishBatch(bid, BatchDone, "{}") }},
		{"LoadEvents", func() error { _, err := s.LoadEvents(bid, "deadbeef", nil, nil); return err }},
		{"AddImportRecords", func() error {
			return s.AddImportRecords(bid, []InsertResult{{Locator: "synthetic:1", Status: RecordOK}})
		}},
		{"RecordEvidenceOriginal", func() error {
			return s.RecordEvidenceOriginal(bid, "/synthetic/orig", 1, "deadbeef", "orig.json")
		}},
		{"OriginalPathForBatch", func() error { _, _, err := s.OriginalPathForBatch(bid); return err }},
		{"FindDoneBatchBySHA", func() error { _, _, err := s.FindDoneBatchBySHA("deadbeef"); return err }},
		{"GetBatch", func() error { _, err := s.GetBatch(bid); return err }},
		{"ListBatches", func() error { _, err := s.ListBatches(); return err }},
		{"ListRunningBatches", func() error { _, err := s.ListRunningBatches(); return err }},
		{"ListImportRecords", func() error { _, err := s.ListImportRecords(bid, "", 0); return err }},
		{"CountImportRecords", func() error { _, err := s.CountImportRecords(bid); return err }},
		{"CountEventsByBatch", func() error { _, err := s.CountEventsByBatch(bid); return err }},
		{"ListEventsByBatch", func() error { _, err := s.ListEventsByBatch(bid, 0); return err }},
		{"AssociateBatchesToCase", func() error { _, err := s.AssociateBatchesToCase(caseID, []int64{bid}); return err }},
		{"AssociateTimeRangeToCase", func() error {
			_, err := s.AssociateTimeRangeToCase(caseID, "2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z")
			return err
		}},
		{"RebuildFTS", func() error { return s.RebuildFTS() }},
		// correlations / findings
		{"ListCorrelations", func() error { _, err := s.ListCorrelations(caseID); return err }},
		{"CorrelationInput", func() error { _, err := s.CorrelationInput(caseID); return err }},
		{"ListFindings", func() error { _, err := s.ListFindings(caseID); return err }},
		{"ReplaceCorrelations", func() error { return s.ReplaceCorrelations(caseID, nil) }},
		// audit
		{"ListAudit", func() error { _, err := s.ListAudit(0); return err }},
		{"AppendAudit", func() error { return s.AppendAudit("closed.test", "synthetic", nil) }},
		// notes
		{"CreateNote", func() error { _, err := s.CreateNote(caseID, "analyst", "body"); return err }},
		{"GetNote", func() error { _, err := s.GetNote(1, false); return err }},
		{"ListNotes", func() error { _, err := s.ListNotes(caseID, false); return err }},
		{"UpdateNote", func() error { _, err := s.UpdateNote(1, "body"); return err }},
		{"DeleteNote", func() error { return s.DeleteNote(1) }},
		{"NoteHistory", func() error { _, err := s.NoteHistory(1); return err }},
		// timeline / bookmarks
		{"SearchEvents", func() error { _, _, err := s.SearchEvents(TimelineFilter{}); return err }},
		{"GroupTimeline", func() error { _, err := s.GroupTimeline(TimelineFilter{}, "day"); return err }},
		{"CreateBookmark", func() error { _, err := s.CreateBookmark(1, "label"); return err }},
		{"DeleteBookmark", func() error { return s.DeleteBookmark(1) }},
		{"ListBookmarks", func() error { _, err := s.ListBookmarks(BookmarkFilter{}); return err }},
		// settings
		{"GetSetting", func() error { _, _, err := s.GetSetting("k"); return err }},
		{"SetSetting", func() error { return s.SetSetting("k", "v") }},
		{"ListSettings", func() error { _, err := s.ListSettings(); return err }},
		{"CountEventsByCase", func() error { _, err := s.CountEventsByCase(1); return err }},
		{"CountEventsByBatch", func() error { _, err := s.CountEventsByBatch(1); return err }},
		{"ListImportRecords", func() error { _, err := s.ListImportRecords(1, RecordOK, 10); return err }},
		{"CountImportRecords", func() error { _, err := s.CountImportRecords(1); return err }},
		{"ListEventsByBatch", func() error { _, err := s.ListEventsByBatch(1, 10); return err }},
		{"ListBatches", func() error { _, err := s.ListBatches(); return err }},
		{"ListRunningBatches", func() error { _, err := s.ListRunningBatches(); return err }},
		{"GetBatch", func() error { _, err := s.GetBatch(1); return err }},
		{"FindDoneBatchBySHA", func() error { _, _, err := s.FindDoneBatchBySHA("deadbeef"); return err }},
		{"OriginalPathForBatch", func() error { _, _, err := s.OriginalPathForBatch(1); return err }},
	}

	for _, c := range checks {
		err := c.fn()
		if err == nil {
			t.Errorf("%s on closed store: expected error, got nil", c.name)
			continue
		}
		if !strings.Contains(err.Error(), "closed") {
			t.Errorf("%s on closed store: unexpected error text: %v", c.name, err)
		}
	}
}
