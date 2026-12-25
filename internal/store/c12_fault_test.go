package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"chronicle/internal/correlate"
	"chronicle/internal/sqlite"
)

// corruptDataPagesBeyondPage1 overwrites every byte from offset 4096 onward
// (all data pages) while keeping page 1 (header + sqlite_master schema)
// intact. This is deliberate fault injection against a synthetic fixture:
// the schema stays valid so a read-only connection opens cleanly, but every
// data-table access must fail with a deterministic SQLite error.
func corruptDataPagesBeyondPage1(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if len(data) <= 4096 {
		t.Fatalf("db file too small to corrupt: %d bytes", len(data))
	}
	for i := 4096; i < len(data); i++ {
		data[i] = 'X'
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// TestC12StoreCorruptFaultSweep exercises every Store method against a
// corrupted database file (C12 fault injection). It proves the error
// propagation contract: no method panics, every data-accessing method
// returns a non-nil error, and read-only guard semantics are preserved.
//
// Mechanism: a healthy synthetic DB is created and closed, WAL sidecars are
// removed, and all data pages (offset 4096+) are overwritten. A read-only
// SQLite handle opens the corrupted file (the WAL journal-mode pragma that
// fails on corrupt pages is skipped for read-only connections), and the
// Store is constructed in-package with ro:false so guardWrite passes and
// write paths reach the transaction layer, where BEGIN fails against the
// read-only connection.
func TestC12StoreCorruptFaultSweep(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fault.db")

	// 1. Healthy synthetic DB to materialize schema and data pages.
	seed, err := Open(Options{Path: path, Actor: "fault-seed", Now: time.Now})
	if err != nil {
		t.Fatalf("seed open: %v", err)
	}
	if _, err := seed.CreateCase("fault case", "seed summary"); err != nil {
		t.Fatalf("seed case: %v", err)
	}
	if _, err := seed.CreateNote(1, "seed-author", "seed body"); err != nil {
		t.Logf("seed note (non-fatal): %v", err)
	}
	if err := seed.Close(); err != nil {
		t.Logf("seed close (non-fatal): %v", err)
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		_ = os.Remove(path + suffix)
	}
	corruptDataPagesBeyondPage1(t, path)

	// 2. Read-only handle over the corrupted file.
	rodb, err := sqlite.Open(path, sqlite.Opts{ReadOnly: true})
	if err != nil {
		t.Fatalf("open corrupted read-only: %v", err)
	}

	// 3. In-package Store construction: ro:false so guardWrite passes and
	// write paths reach the failing transaction layer.
	s := &Store{db: rodb, ro: false, actor: "fault", now: time.Now}

	// Every accessor below must return a non-nil error against the corrupt
	// database. Methods that validate input first may return ErrInvalid
	// instead of a SQLite error; both are correct error propagation.
	mustErr := func(name string, err error) {
		t.Helper()
		if err == nil {
			t.Errorf("%s: want error against corrupted db, got nil", name)
		}
	}

	// Read paths.
	_, _, err = s.GetSetting("theme")
	mustErr("GetSetting", err)
	_, err = s.ListSettings()
	mustErr("ListSettings", err)
	_, err = s.ListCases(false)
	mustErr("ListCases", err)
	_, err = s.GetCase(1, false)
	mustErr("GetCase", err)
	_, err = s.UpdateCase(1, CaseUpdate{})
	mustErr("UpdateCase", err)
	mustErr("DeleteCase", s.DeleteCase(1))
	_, err = s.CountEventsByCase(1)
	mustErr("CountEventsByCase", err)
	_, err = s.ListEventsByCase(1, 10)
	mustErr("ListEventsByCase", err)
	_, err = s.ListEntities(nil, 10)
	mustErr("ListEntities", err)
	_, err = s.ListEntitiesForCase(1, 10)
	mustErr("ListEntitiesForCase", err)
	_, err = s.ListEntitiesWithCounts(10)
	mustErr("ListEntitiesWithCounts", err)
	_, err = s.ListEvents(EventFilter{})
	mustErr("ListEvents", err)
	_, err = s.GetEvent(1)
	mustErr("GetEvent", err)
	_, err = s.ListEventEntities(1)
	mustErr("ListEventEntities", err)
	_, _, err = s.SearchEvents(TimelineFilter{Q: "token", Limit: 10})
	mustErr("SearchEvents", err)
	_, err = s.GroupTimeline(TimelineFilter{Limit: 10}, "day")
	mustErr("GroupTimeline", err)
	mustErr("TombstoneEvent", s.TombstoneEvent(1))
	_, err = s.CreateBookmark(1, "label")
	mustErr("CreateBookmark", err)
	_, err = s.ListBookmarks(BookmarkFilter{})
	mustErr("ListBookmarks", err)
	mustErr("DeleteBookmark", s.DeleteBookmark(1))
	_, err = s.ListBatches()
	mustErr("ListBatches", err)
	_, err = s.ListRunningBatches()
	mustErr("ListRunningBatches", err)
	_, _, err = s.FindDoneBatchBySHA("deadbeef")
	mustErr("FindDoneBatchBySHA", err)
	_, err = s.GetBatch(1)
	mustErr("GetBatch", err)
	_, err = s.CountEventsByBatch(1)
	mustErr("CountEventsByBatch", err)
	_, err = s.ListEventsByBatch(1, 10)
	mustErr("ListEventsByBatch", err)
	_, _, err = s.OriginalPathForBatch(1)
	mustErr("OriginalPathForBatch", err)
	_, err = s.CountImportRecords(1)
	mustErr("CountImportRecords", err)
	_, err = s.ListImportRecords(1, "", 10)
	mustErr("ListImportRecords", err)
	_, err = s.ListNotes(1, false)
	mustErr("ListNotes", err)
	_, err = s.ListAllNotes(10)
	mustErr("ListAllNotes", err)
	_, err = s.GetNote(1, false)
	mustErr("GetNote", err)
	_, err = s.UpdateNote(1, "body")
	mustErr("UpdateNote", err)
	mustErr("DeleteNote", s.DeleteNote(1))
	_, err = s.NoteHistory(1)
	mustErr("NoteHistory", err)
	_, err = s.ListCorrelations(1)
	mustErr("ListCorrelations", err)
	_, err = s.ListFindings(1)
	mustErr("ListFindings", err)
	_, err = s.ListAllFindings(10)
	mustErr("ListAllFindings", err)
	_, err = s.CorrelationInput(1)
	mustErr("CorrelationInput", err)
	_, err = s.ListAudit(10)
	mustErr("ListAudit", err)

	// Write paths: guardWrite passes (ro:false), then the transaction layer
	// fails against the read-only connection.
	mustErr("SetSetting", s.SetSetting("theme", "dark"))
	mustErr("AppendAudit", s.AppendAudit("action", "target", nil))
	_, err = s.BeginBatch("json", "src", "sha", 10)
	if err == nil {
		t.Errorf("BeginBatch: want error against corrupted db")
	}
	mustErr("FinishBatch", s.FinishBatch(1, "done", "{}"))
	mustErr("RecordEvidenceOriginal", s.RecordEvidenceOriginal(1, "stored", 10, "sha", "name"))
	mustErr("AddImportRecords", s.AddImportRecords(1, []InsertResult{{Locator: "loc:1", Status: "ok", EventID: 1}}))
	mustErr("RebuildFTS", s.RebuildFTS())
	mustErr("ReplaceCorrelations", s.ReplaceCorrelations(1, []correlate.Row{{
		SubjectA: "a", SubjectB: "b", Metric: "cooccurrence", Value: 10,
		Confidence: "high", Sources: []correlate.SourceRef{{EventID: 1}},
		Alternatives: []string{"benign"},
	}}))
	_, err = s.LoadEvents(1, "sha", []Event{{
		OccurredAt: "2024-01-01T00:00:00Z", TimePrecision: "second",
		Kind: "login", Actor: "u1", Action: "auth", Outcome: "ok",
		RawText: "x", SourceLocator: "loc:1", ContentHash: "hash",
	}}, nil)
	if err == nil {
		t.Errorf("LoadEvents: want error against corrupted db")
	}
	_, err = s.AssociateBatchesToCase(1, []int64{1})
	if err == nil {
		t.Errorf("AssociateBatchesToCase: want error against corrupted db")
	}
	_, err = s.AssociateTimeRangeToCase(1, "2024-01-01T00:00:00Z", "2024-01-02T00:00:00Z")
	if err == nil {
		t.Errorf("AssociateTimeRangeToCase: want error against corrupted db")
	}
	mustErr("quickCheck", s.quickCheck())
	_, err = s.needsMigration()
	mustErr("needsMigration", err)

	// Accessors that do not touch the database must keep working.
	if s.ReadOnly() {
		t.Errorf("ReadOnly(): want false for ro:false store")
	}
	if s.Actor() != "fault" {
		t.Errorf("Actor(): got %q", s.Actor())
	}
	if s.DB() == nil {
		t.Errorf("DB(): want non-nil handle")
	}
	if err := s.Close(); err != nil {
		t.Logf("Close (non-fatal): %v", err)
	}
}
