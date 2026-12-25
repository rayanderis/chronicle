package store

// C12 coverage milestone, round 3: error-path and lifecycle coverage for the
// store package. All data is synthetic. Three test groups:
//
//   1. TestC12ClosedStoreFailsClean: after Close, every exported read and
//      write method must surface an error rather than panic.
//   2. TestC12BusinessErrorPaths: ErrInvalid / ErrNotFound validation and
//      lookup branches across cases, notes, bookmarks, events, batches,
//      correlations and settings, plus empty-result reads that must not error.
//   3. TestC12OpenFailsClosed: Open fails on an empty path, a corrupt
//      database file (RW and RO modes) and a missing read-only database.

import (
	"chronicle/internal/correlate"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// c12Err asserts that fn returns a non-nil error.
func c12Err(t *testing.T, name string, fn func() error) {
	t.Helper()
	if err := fn(); err == nil {
		t.Errorf("%s: expected error, got nil", name)
	}
}

// c12Err2 asserts that fn returns a non-nil error (two-value result).
func c12Err2[T any](t *testing.T, name string, fn func() (T, error)) {
	t.Helper()
	if _, err := fn(); err == nil {
		t.Errorf("%s: expected error, got nil", name)
	}
}

// c12Err3 asserts that fn returns a non-nil error (three-value result).
func c12Err3[T any](t *testing.T, name string, fn func() (T, bool, error)) {
	t.Helper()
	if _, _, err := fn(); err == nil {
		t.Errorf("%s: expected error, got nil", name)
	}
}

// TestC12ClosedStoreFailsClean closes a seeded store, then calls every
// exported read and write method. All database-backed calls must return an
// error; none may panic. This exercises the connection-closed guard of the
// sqlite wrapper through the whole store API surface.
func TestC12ClosedStoreFailsClean(t *testing.T) {
	s, caseID, batchID := c12seed(t)
	if err := s.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	// Read surface.
	c12Err2(t, "ListCases", func() ([]Case, error) { return s.ListCases(false) })
	c12Err2(t, "GetCase", func() (Case, error) { return s.GetCase(caseID, false) })
	c12Err2(t, "ListNotes", func() ([]Note, error) { return s.ListNotes(caseID, false) })
	c12Err2(t, "ListAllNotes", func() ([]Note, error) { return s.ListAllNotes(10) })
	c12Err2(t, "GetNote", func() (Note, error) { return s.GetNote(1, false) })
	c12Err2(t, "NoteHistory", func() ([]NoteHistoryEntry, error) { return s.NoteHistory(1) })
	c12Err2(t, "ListEvents", func() ([]EventRow, error) {
		return s.ListEvents(EventFilter{CaseID: &caseID, Limit: 10})
	})
	c12Err2(t, "GetEvent", func() (EventRow, error) { return s.GetEvent(1) })
	c12Err2(t, "ListEventsByCase", func() ([]EventRow, error) { return s.ListEventsByCase(caseID, 10) })
	c12Err2(t, "ListEventsByBatch", func() ([]EventRow, error) { return s.ListEventsByBatch(batchID, 10) })
	c12Err2(t, "CountEventsByCase", func() (int64, error) { return s.CountEventsByCase(caseID) })
	c12Err2(t, "CountEventsByBatch", func() (int64, error) { return s.CountEventsByBatch(batchID) })
	c12Err2(t, "ListBatches", func() ([]ImportBatch, error) { return s.ListBatches() })
	c12Err2(t, "ListRunningBatches", func() ([]ImportBatch, error) { return s.ListRunningBatches() })
	c12Err2(t, "GetBatch", func() (ImportBatch, error) { return s.GetBatch(batchID) })
	c12Err3(t, "FindDoneBatchBySHA", func() (ImportBatch, bool, error) {
		return s.FindDoneBatchBySHA("sha256:c12closed")
	})
	c12Err2(t, "ListImportRecords", func() ([]ImportRecord, error) {
		return s.ListImportRecords(batchID, "", 10)
	})
	c12Err2(t, "CountImportRecords", func() (map[string]int64, error) {
		return s.CountImportRecords(batchID)
	})
	c12Err3(t, "OriginalPathForBatch", func() (string, bool, error) {
		return s.OriginalPathForBatch(batchID)
	})
	c12Err(t, "SearchEvents", func() error {
		_, _, err := s.SearchEvents(TimelineFilter{Q: "closed", Limit: 10})
		return err
	})
	c12Err2(t, "GroupTimeline", func() ([]TimelineGroup, error) {
		return s.GroupTimeline(TimelineFilter{}, "hour")
	})
	c12Err2(t, "ListBookmarks", func() ([]Bookmark, error) {
		return s.ListBookmarks(BookmarkFilter{})
	})
	c12Err2(t, "ListEntities", func() ([]Entity, error) { return s.ListEntities(nil, 10) })
	c12Err2(t, "ListEntitiesForCase", func() ([]Entity, error) {
		return s.ListEntitiesForCase(caseID, 10)
	})
	c12Err2(t, "ListEventEntities", func() ([]EntityLink, error) {
		return s.ListEventEntities(1)
	})
	c12Err2(t, "ListEntitiesWithCounts", func() ([]EntityCount, error) {
		return s.ListEntitiesWithCounts(10)
	})
	c12Err2(t, "ListCorrelations", func() ([]CorrelationRow, error) {
		return s.ListCorrelations(caseID)
	})
	c12Err2(t, "CorrelationInput", func() ([]correlate.Event, error) {
		return s.CorrelationInput(caseID)
	})
	c12Err2(t, "ListFindings", func() ([]FindingRow, error) {
		return s.ListFindings(caseID)
	})
	c12Err2(t, "ListAllFindings", func() ([]FindingRow, error) {
		return s.ListAllFindings(10)
	})
	c12Err2(t, "ListAudit", func() ([]AuditEntry, error) { return s.ListAudit(10) })
	c12Err3(t, "GetSetting", func() (string, bool, error) {
		return s.GetSetting("c12.closed.key")
	})
	c12Err2(t, "ListSettings", func() (map[string]string, error) {
		return s.ListSettings()
	})
	c12Err2(t, "AppliedVersions", func() ([]AppliedVersion, error) {
		return AppliedVersions(s.DB())
	})

	// Write surface.
	c12Err2(t, "BeginBatch", func() (int64, error) {
		return s.BeginBatch("jsonl", "/synthetic/closed.jsonl", "sha256:closed", 1)
	})
	c12Err2(t, "LoadEvents", func() ([]InsertResult, error) {
		ev := c12event("2026-01-01T00:00:00Z", "login", "alice", "auth", "ok", nil)
		return s.LoadEvents(batchID, "sha256:closed", []Event{ev}, nil)
	})
	c12Err(t, "AddImportRecords", func() error {
		rec := InsertResult{Locator: "line:1", Status: RecordOK, EventID: 1}
		return s.AddImportRecords(batchID, []InsertResult{rec})
	})
	c12Err(t, "RecordEvidenceOriginal", func() error {
		return s.RecordEvidenceOriginal(batchID, "/synthetic/closed.jsonl", 10,
			"sha256:closed", "closed.jsonl")
	})
	c12Err(t, "RebuildFTS", s.RebuildFTS)
	c12Err2(t, "AssociateBatchesToCase", func() (int64, error) {
		return s.AssociateBatchesToCase(caseID, []int64{batchID})
	})
	c12Err2(t, "AssociateTimeRangeToCase", func() (int64, error) {
		return s.AssociateTimeRangeToCase(caseID, "2026-01-01T00:00:00Z", "2026-01-31T23:59:59Z")
	})
	c12Err(t, "TombstoneEvent", func() error { return s.TombstoneEvent(1) })
	c12Err2(t, "CreateBookmark", func() (Bookmark, error) {
		return s.CreateBookmark(1, "closed-label")
	})
	c12Err(t, "DeleteBookmark", func() error { return s.DeleteBookmark(1) })
	c12Err2(t, "CreateNote", func() (Note, error) {
		return s.CreateNote(caseID, "c12-analyst", "closed note body")
	})
	c12Err2(t, "UpdateNote", func() (Note, error) { return s.UpdateNote(1, "edited") })
	c12Err(t, "DeleteNote", func() error { return s.DeleteNote(1) })
	c12Err2(t, "CreateCase", func() (Case, error) {
		return s.CreateCase("closed case", "closed summary")
	})
	c12Err2(t, "UpdateCase", func() (Case, error) {
		return s.UpdateCase(caseID, CaseUpdate{})
	})
	c12Err(t, "DeleteCase", func() error { return s.DeleteCase(caseID) })
	c12Err(t, "SetSetting", func() error { return s.SetSetting("c12.closed.key", "v") })
	c12Err(t, "AppendAudit", func() error {
		return s.AppendAudit("c12.closed", "target", nil)
	})
	c12Err(t, "ReplaceCorrelations", func() error {
		row := correlate.Row{SubjectA: "alice", SubjectB: "vm02", Metric: "cooccurrence",
			Value: 1, Confidence: "high", Alternatives: []string{"benign"}}
		return s.ReplaceCorrelations(caseID, []correlate.Row{row})
	})
	c12Err(t, "UpsertEntities", func() error {
		ref := EntityRef{Type: "account", Name: "alice", Role: "user"}
		return s.UpsertEntities(s.DB(), nil, 1, []EntityRef{ref}, "2026-01-01T00:00:00Z")
	})
}

// TestC12BusinessErrorPaths drives the ErrInvalid and ErrNotFound branches
// across the store API on an open store, plus empty-result reads that must
// succeed with zero rows. All identifiers are synthetic.
func TestC12BusinessErrorPaths(t *testing.T) {
	s, caseID, batchID := c12seed(t)
	t.Cleanup(func() { _ = s.Close() })
	missing := int64(999999)

	// ErrInvalid validation branches.
	if _, err := s.AssociateBatchesToCase(caseID, nil); !errors.Is(err, ErrInvalid) {
		t.Errorf("AssociateBatchesToCase(nil): got %v, want ErrInvalid", err)
	}
	if _, err := s.CreateBookmark(0, "label"); !errors.Is(err, ErrInvalid) {
		t.Errorf("CreateBookmark(0): got %v, want ErrInvalid", err)
	}
	if err := s.DeleteBookmark(0); !errors.Is(err, ErrInvalid) {
		t.Errorf("DeleteBookmark(0): got %v, want ErrInvalid", err)
	}
	if err := s.TombstoneEvent(0); !errors.Is(err, ErrInvalid) {
		t.Errorf("TombstoneEvent(0): got %v, want ErrInvalid", err)
	}
	if _, _, err := s.GetSetting(""); !errors.Is(err, ErrInvalid) {
		t.Errorf("GetSetting empty key: got %v, want ErrInvalid", err)
	}
	if err := s.SetSetting("", "value"); !errors.Is(err, ErrInvalid) {
		t.Errorf("SetSetting empty key: got %v, want ErrInvalid", err)
	}
	if _, err := s.CorrelationInput(0); !errors.Is(err, ErrInvalid) {
		t.Errorf("CorrelationInput(0): got %v, want ErrInvalid", err)
	}
	if err := s.FinishBatch(batchID, "not-a-status", "{}"); !errors.Is(err, ErrInvalid) {
		t.Errorf("FinishBatch bad status: got %v, want ErrInvalid", err)
	}
	if err := s.FinishBatch(batchID, BatchDone, "not-json"); !errors.Is(err, ErrInvalid) {
		t.Errorf("FinishBatch bad stats: got %v, want ErrInvalid", err)
	}
	if _, err := s.GroupTimeline(TimelineFilter{}, "bogus-group"); !errors.Is(err, ErrInvalid) {
		t.Errorf("GroupTimeline bogus group: got %v, want ErrInvalid", err)
	}
	if _, err := s.AssociateTimeRangeToCase(caseID, "not-rfc3339", "2026-01-02T00:00:00Z"); !errors.Is(err, ErrInvalid) {
		t.Errorf("AssociateTimeRangeToCase bad from: got %v, want ErrInvalid", err)
	}
	if _, err := s.AssociateTimeRangeToCase(caseID, "2026-01-01T00:00:00Z", "also-bad"); !errors.Is(err, ErrInvalid) {
		t.Errorf("AssociateTimeRangeToCase bad to: got %v, want ErrInvalid", err)
	}

	// ErrNotFound lookup branches.
	if _, err := s.GetEvent(missing); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetEvent missing: got %v, want ErrNotFound", err)
	}
	if _, err := s.GetCase(missing, false); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetCase missing: got %v, want ErrNotFound", err)
	}
	if _, err := s.GetNote(missing, false); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetNote missing: got %v, want ErrNotFound", err)
	}
	if err := s.DeleteNote(missing); !errors.Is(err, ErrNotFound) {
		t.Errorf("DeleteNote missing: got %v, want ErrNotFound", err)
	}
	if err := s.DeleteCase(missing); !errors.Is(err, ErrNotFound) {
		t.Errorf("DeleteCase missing: got %v, want ErrNotFound", err)
	}
	if err := s.DeleteBookmark(missing); !errors.Is(err, ErrNotFound) {
		t.Errorf("DeleteBookmark missing: got %v, want ErrNotFound", err)
	}
	if err := s.TombstoneEvent(missing); !errors.Is(err, ErrNotFound) {
		t.Errorf("TombstoneEvent missing: got %v, want ErrNotFound", err)
	}
	if err := s.FinishBatch(missing, BatchDone, "{}"); !errors.Is(err, ErrNotFound) {
		t.Errorf("FinishBatch missing batch: got %v, want ErrNotFound", err)
	}
	if _, err := s.UpdateNote(missing, "body"); !errors.Is(err, ErrNotFound) {
		t.Errorf("UpdateNote missing: got %v, want ErrNotFound", err)
	}
	title, summary := "updated title", "updated summary"
	if _, err := s.UpdateCase(missing, CaseUpdate{Title: &title, Summary: &summary}); !errors.Is(err, ErrNotFound) {
		t.Errorf("UpdateCase missing: got %v, want ErrNotFound", err)
	}
	if _, err := s.AssociateBatchesToCase(caseID, []int64{missing}); !errors.Is(err, ErrNotFound) {
		t.Errorf("AssociateBatchesToCase missing batch: got %v, want ErrNotFound", err)
	}
	if _, err := s.AssociateBatchesToCase(missing, []int64{batchID}); !errors.Is(err, ErrNotFound) {
		t.Errorf("AssociateBatchesToCase missing case: got %v, want ErrNotFound", err)
	}
	if _, err := s.AssociateTimeRangeToCase(missing, "2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z"); !errors.Is(err, ErrNotFound) {
		t.Errorf("AssociateTimeRangeToCase missing case: got %v, want ErrNotFound", err)
	}
	if _, err := s.CreateBookmark(missing, "label"); !errors.Is(err, ErrNotFound) {
		t.Errorf("CreateBookmark missing event: got %v, want ErrNotFound", err)
	}

	// Settings round trip and absent key.
	if err := s.SetSetting("c12.test.key", "value"); err != nil {
		t.Fatalf("SetSetting: %v", err)
	}
	if v, ok, err := s.GetSetting("c12.test.key"); err != nil || !ok || v != "value" {
		t.Errorf("GetSetting round trip: v=%q ok=%v err=%v", v, ok, err)
	}
	if v, ok, err := s.GetSetting("c12.absent.key"); err != nil || ok || v != "" {
		t.Errorf("GetSetting absent: v=%q ok=%v err=%v", v, ok, err)
	}

	// Empty-result reads must succeed with zero rows.
	if rows, err := s.ListCorrelations(missing); err != nil || len(rows) != 0 {
		t.Errorf("ListCorrelations empty: n=%d err=%v", len(rows), err)
	}
	if rows, err := s.ListFindings(missing); err != nil || len(rows) != 0 {
		t.Errorf("ListFindings empty: n=%d err=%v", len(rows), err)
	}
	if rows, err := s.ListEvents(EventFilter{CaseID: &missing, Limit: 10}); err != nil || len(rows) != 0 {
		t.Errorf("ListEvents empty: n=%d err=%v", len(rows), err)
	}
	if rows, _, err := s.SearchEvents(TimelineFilter{Q: "zzzznomatch", Limit: 10}); err != nil || len(rows) != 0 {
		t.Errorf("SearchEvents empty: n=%d err=%v", len(rows), err)
	}
	if rows, err := s.ListBookmarks(BookmarkFilter{EventID: &missing}); err != nil || len(rows) != 0 {
		t.Errorf("ListBookmarks empty: n=%d err=%v", len(rows), err)
	}
	if rows, err := s.NoteHistory(missing); err != nil || len(rows) != 0 {
		t.Errorf("NoteHistory empty: n=%d err=%v", len(rows), err)
	}
	if rows, err := s.ListImportRecords(missing, "", 10); err != nil || len(rows) != 0 {
		t.Errorf("ListImportRecords empty: n=%d err=%v", len(rows), err)
	}
	if counts, err := s.CountImportRecords(missing); err != nil || len(counts) != 0 {
		t.Errorf("CountImportRecords empty: n=%d err=%v", len(counts), err)
	}
	if _, found, err := s.OriginalPathForBatch(missing); err != nil || found {
		t.Errorf("OriginalPathForBatch absent: found=%v err=%v", found, err)
	}
	if _, found, err := s.FindDoneBatchBySHA("sha256:absent"); err != nil || found {
		t.Errorf("FindDoneBatchBySHA absent: found=%v err=%v", found, err)
	}
	if rows, err := s.ListEventEntities(missing); err != nil || len(rows) != 0 {
		t.Errorf("ListEventEntities empty: n=%d err=%v", len(rows), err)
	}
	if n, err := s.CountEventsByCase(missing); err != nil || n != 0 {
		t.Errorf("CountEventsByCase empty: n=%d err=%v", n, err)
	}
	if n, err := s.CountEventsByBatch(missing); err != nil || n != 0 {
		t.Errorf("CountEventsByBatch empty: n=%d err=%v", n, err)
	}
	if rows, err := s.CorrelationInput(missing); err != nil || len(rows) != 0 {
		t.Errorf("CorrelationInput empty: n=%d err=%v", len(rows), err)
	}
}

// TestC12OpenFailsClosed verifies the fail-closed Open paths: empty path,
// corrupt database file (read-write and read-only modes), missing database
// in read-only mode, and the read-only write guard on a healthy store.
func TestC12OpenFailsClosed(t *testing.T) {
	dir := t.TempDir()

	// Empty path must fail closed.
	if _, err := Open(Options{}); err == nil {
		t.Error("Open with empty Path: expected error")
	}

	// Corrupt database file: not a SQLite image at all.
	corrupt := filepath.Join(dir, "corrupt.db")
	if err := os.WriteFile(corrupt, []byte("this is not a sqlite database"), 0o600); err != nil {
		t.Fatalf("write corrupt fixture: %v", err)
	}
	if _, err := Open(Options{Path: corrupt}); err == nil {
		t.Error("Open read-write on corrupt file: expected error")
	}
	if _, err := Open(Options{Path: corrupt, ReadOnly: true}); err == nil {
		t.Error("Open read-only on corrupt file: expected error")
	}

	// Missing database in read-only mode must fail closed.
	if _, err := Open(Options{Path: filepath.Join(dir, "missing.db"), ReadOnly: true}); err == nil {
		t.Error("Open read-only on missing database: expected error")
	}

	// Healthy store: RW open sets the actor, RO open rejects writes with
	// ErrReadOnly before reaching SQLite.
	healthy := filepath.Join(dir, "healthy.db")
	rw, err := Open(Options{Path: healthy, Actor: "c12-analyst"})
	if err != nil {
		t.Fatalf("Open healthy: %v", err)
	}
	if rw.Actor() != "c12-analyst" || rw.ReadOnly() {
		t.Errorf("actor/readonly mismatch: actor=%q readonly=%v", rw.Actor(), rw.ReadOnly())
	}
	if err := rw.Close(); err != nil {
		t.Fatalf("close rw: %v", err)
	}
	ro, err := Open(Options{Path: healthy, ReadOnly: true})
	if err != nil {
		t.Fatalf("Open read-only healthy: %v", err)
	}
	if err := ro.SetSetting("c12.ro.key", "v"); err == nil {
		t.Error("SetSetting on read-only store: expected ErrReadOnly")
	} else if !errors.Is(err, ErrReadOnly) {
		t.Errorf("SetSetting on read-only store: got %v, want ErrReadOnly", err)
	}
	if err := ro.Close(); err != nil {
		t.Fatalf("close ro: %v", err)
	}
}

// TestC12MigrationLoadFailClosed covers the LoadMigrations error paths
// (ReadDir failure, ReadFile failure) with synthetic in-memory fs.FS
// implementations, and AppliedVersions against a closed database. All data
// is synthetic; no external filesystem is touched.
func TestC12MigrationLoadFailClosed(t *testing.T) {
	// ReadDir failure: Open("migrations") injected error.
	if _, err := LoadMigrations(c12FailFS("migrations")); err == nil {
		t.Error("LoadMigrations with failing ReadDir: expected error")
	}

	// ReadFile failure: directory lists one file, but opening that file
	// fails.
	if _, err := LoadMigrations(c12ListFS{failFile: "001_a.sql"}); err == nil {
		t.Error("LoadMigrations with failing ReadFile: expected error")
	}

	// AppliedVersions against a closed store must surface the error.
	s := openRW(t)
	if err := s.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, err := AppliedVersions(s.DB()); err == nil {
		t.Error("AppliedVersions on closed DB: expected error")
	}
}

// c12FailFS is an fs.FS whose Open always fails for the named path.
type c12FailFS string

func (f c12FailFS) Open(name string) (fs.File, error) {
	if string(f) == name {
		return nil, errors.New("synthetic fs: injected failure")
	}
	return nil, fs.ErrNotExist
}

// c12ListFS is an fs.FS that lists one synthetic migration file but fails
// to open that file, exercising the ReadFile error path.
type c12ListFS struct{ failFile string }

func (f c12ListFS) Open(name string) (fs.File, error) {
	if name == "migrations" {
		return &c12DirFile{}, nil
	}
	if name == "migrations/"+f.failFile {
		return nil, errors.New("synthetic fs: injected failure")
	}
	return nil, fs.ErrNotExist
}

type c12DirFile struct{}

func (d *c12DirFile) Stat() (fs.FileInfo, error) {
	return nil, errors.New("synthetic directory")
}
func (d *c12DirFile) Close() error             { return nil }
func (d *c12DirFile) Read([]byte) (int, error) { return 0, io.EOF }
func (d *c12DirFile) ReadDir(int) ([]fs.DirEntry, error) {
	return []fs.DirEntry{c12DirEntry{name: "001_a.sql"}, c12DirEntry{name: "000_sub", isDir: true}}, nil
}

type c12DirEntry struct {
	name  string
	isDir bool
}

func (e c12DirEntry) Name() string      { return e.name }
func (e c12DirEntry) IsDir() bool       { return e.isDir }
func (e c12DirEntry) Type() fs.FileMode { return 0 }
func (e c12DirEntry) Info() (fs.FileInfo, error) {
	return nil, errors.New("synthetic entry")
}
