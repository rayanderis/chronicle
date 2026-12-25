package store

// C12 coverage milestone: read-only guard matrix, error-contract tests
// and direct helper unit tests for the store package.

import (
	"errors"
	"os"

	"chronicle/internal/correlate"
	"path/filepath"
	"testing"
)

func TestC12StoreReadOnlyGuard(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ro.db")
	s, err := Open(Options{Path: path})
	if err != nil {
		t.Fatalf("open rw: %v", err)
	}
	c, err := s.CreateCase("RO Seed", "fixture")
	if err != nil {
		t.Fatalf("create case: %v", err)
	}
	bid, err := s.BeginBatch("jsonl", "/synthetic/ro.jsonl", "sha256:ro", 1)
	if err != nil {
		t.Fatalf("begin batch: %v", err)
	}
	if _, err := s.LoadEvents(bid, "sha256:ro", []Event{
		c12event("2026-01-01T00:00:00Z", "login", "alice", "auth", "ok", nil),
	}, nil); err != nil {
		t.Fatalf("load events: %v", err)
	}
	n, err := s.CreateNote(c.ID, "author", "body")
	if err != nil {
		t.Fatalf("create note: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("close rw: %v", err)
	}

	ro, err := Open(Options{Path: path, ReadOnly: true})
	if err != nil {
		t.Fatalf("open ro: %v", err)
	}
	defer ro.Close()
	if !ro.ReadOnly() {
		t.Error("ReadOnly() = false on read-only store")
	}

	mustRO := func(name string, err error) {
		t.Helper()
		if !errors.Is(err, ErrReadOnly) {
			t.Errorf("%s: err = %v, want ErrReadOnly", name, err)
		}
	}
	title := "updated"
	status := "closed"
	cu := CaseUpdate{Title: &title, Status: &status}

	mustRO("CreateCase", func() error { _, e := ro.CreateCase("x", "y"); return e }())
	mustRO("UpdateCase", func() error { _, e := ro.UpdateCase(c.ID, cu); return e }())
	mustRO("DeleteCase", func() error { return ro.DeleteCase(c.ID) }())
	mustRO("ReplaceCorrelations", func() error { return ro.ReplaceCorrelations(c.ID, nil) }())
	mustRO("BeginBatch", func() error { _, e := ro.BeginBatch("csv", "/x", "sha", 1); return e }())
	mustRO("FinishBatch", func() error { return ro.FinishBatch(bid, BatchDone, "{}") }())
	mustRO("RecordEvidenceOriginal", func() error { return ro.RecordEvidenceOriginal(bid, "/p", 1, "sha", "n") }())
	mustRO("LoadEvents", func() error {
		_, e := ro.LoadEvents(bid, "sha", []Event{c12event("2026-02-01T00:00:00Z", "k", "a", "b", "c", nil)}, nil)
		return e
	}())
	mustRO("AddImportRecords", func() error { return ro.AddImportRecords(bid, nil) }())
	mustRO("RebuildFTS", func() error { return ro.RebuildFTS() }())
	mustRO("AssociateBatchesToCase", func() error { _, e := ro.AssociateBatchesToCase(c.ID, []int64{bid}); return e }())
	mustRO("AssociateTimeRangeToCase", func() error {
		_, e := ro.AssociateTimeRangeToCase(c.ID, "2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z")
		return e
	}())
	mustRO("CreateNote", func() error { _, e := ro.CreateNote(c.ID, "a", "b"); return e }())
	mustRO("UpdateNote", func() error { _, e := ro.UpdateNote(n.ID, "b2"); return e }())
	mustRO("DeleteNote", func() error { return ro.DeleteNote(n.ID) }())
	mustRO("SetSetting", func() error { return ro.SetSetting("k", "v") }())
	mustRO("AppendAudit", func() error { return ro.AppendAudit("act", "tgt", nil) }())
	mustRO("CreateBookmark", func() error { _, e := ro.CreateBookmark(1, "lbl"); return e }())
	mustRO("DeleteBookmark", func() error { return ro.DeleteBookmark(1) }())
	mustRO("TombstoneEvent", func() error { return ro.TombstoneEvent(1) }())
}

func TestC12StoreErrorContracts(t *testing.T) {
	s := openRW(t)

	// Unknown-ID reads map to ErrNotFound.
	if _, err := s.GetCase(999999, false); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetCase(unknown): err = %v, want ErrNotFound", err)
	}
	if _, err := s.GetNote(999999, false); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetNote(unknown): err = %v, want ErrNotFound", err)
	}
	if _, err := s.GetBatch(999999); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetBatch(unknown): err = %v, want ErrNotFound", err)
	}
	if _, err := s.UpdateNote(999999, "body"); !errors.Is(err, ErrNotFound) {
		t.Errorf("UpdateNote(unknown): err = %v, want ErrNotFound", err)
	}
	if _, err := s.GetEvent(999999); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetEvent(unknown): err = %v, want ErrNotFound", err)
	}

	// Unknown SHA lookup is a clean miss, not an error.
	if _, found, err := s.FindDoneBatchBySHA("sha256:never"); err != nil || found {
		t.Errorf("FindDoneBatchBySHA(unknown): found = %v, err = %v", found, err)
	}

	// Invalid-input contracts.
	if _, err := s.CreateCase("", "summary"); !errors.Is(err, ErrInvalid) {
		t.Errorf("CreateCase(empty title): err = %v, want ErrInvalid", err)
	}
	c, err := s.CreateCase("Contract Case", "fixture")
	if err != nil {
		t.Fatalf("create case: %v", err)
	}
	badStatus := " Exploded "
	if _, err := s.UpdateCase(c.ID, CaseUpdate{Status: &badStatus}); !errors.Is(err, ErrInvalid) {
		t.Errorf("UpdateCase(bad status): err = %v, want ErrInvalid", err)
	}
	emptyTitle := "   "
	if _, err := s.UpdateCase(c.ID, CaseUpdate{Title: &emptyTitle}); !errors.Is(err, ErrInvalid) {
		t.Errorf("UpdateCase(blank title): err = %v, want ErrInvalid", err)
	}
}

func TestC12StoreOpenFailures(t *testing.T) {
	// Empty path is rejected before touching the filesystem.
	if _, err := Open(Options{Path: ""}); err == nil {
		t.Error("Open(empty path): err = nil, want error")
	}
	// A directory is not a valid database file.
	if _, err := Open(Options{Path: t.TempDir()}); err == nil {
		t.Error("Open(directory): err = nil, want error")
	}
	// Read-only open refuses a missing database.
	missing := filepath.Join(t.TempDir(), "absent.db")
	if _, err := Open(Options{Path: missing, ReadOnly: true}); err == nil {
		t.Error("Open(readonly missing): err = nil, want error")
	}
	// Corrupt database content fails closed (quick_check / migration guard).
	corrupt := filepath.Join(t.TempDir(), "corrupt.db")
	if err := osWriteTestFile(corrupt, "this is not a sqlite database\n"); err != nil {
		t.Fatalf("write corrupt file: %v", err)
	}
	if _, err := Open(Options{Path: corrupt}); err == nil {
		t.Error("Open(corrupt file): err = nil, want error")
	}
}

func TestC12StoreHelperFuncs(t *testing.T) {
	// anyStr covers nil, string and non-string branches.
	if got := anyStr(nil); got != nil {
		t.Errorf("anyStr(nil) = %v, want nil", got)
	}
	if got := anyStr("synthetic"); got == nil || *got != "synthetic" {
		t.Errorf("anyStr(string) = %v", got)
	}
	if got := anyStr(42); got == nil || *got != "42" {
		t.Errorf("anyStr(int) = %v", got)
	}
	// anyText covers nil, string and non-string branches.
	if got := anyText(nil); got != "" {
		t.Errorf("anyText(nil) = %q", got)
	}
	if got := anyText("text"); got != "text" {
		t.Errorf("anyText(string) = %q", got)
	}
	if got := anyText(7); got != "7" {
		t.Errorf("anyText(int) = %q", got)
	}
}

// osWriteTestFile writes synthetic content with owner-only permissions.
func osWriteTestFile(path, content string) error {
	return os.WriteFile(path, []byte(content), 0600)
}

func TestC12StoreValidationMatrix(t *testing.T) {
	s := openRW(t)

	// CreateBookmark rejects non-positive event ids.
	if _, err := s.CreateBookmark(0, "lbl"); !errors.Is(err, ErrInvalid) {
		t.Errorf("CreateBookmark(0): err = %v, want ErrInvalid", err)
	}
	if _, err := s.CreateBookmark(-1, "lbl"); !errors.Is(err, ErrInvalid) {
		t.Errorf("CreateBookmark(-1): err = %v, want ErrInvalid", err)
	}
	// CreateBookmark on an unknown event maps to ErrNotFound.
	if _, err := s.CreateBookmark(999999, "lbl"); !errors.Is(err, ErrNotFound) {
		t.Errorf("CreateBookmark(unknown): err = %v, want ErrNotFound", err)
	}
	// TombstoneEvent rejects non-positive ids and unknown events.
	if err := s.TombstoneEvent(0); !errors.Is(err, ErrInvalid) {
		t.Errorf("TombstoneEvent(0): err = %v, want ErrInvalid", err)
	}
	if err := s.TombstoneEvent(-5); !errors.Is(err, ErrInvalid) {
		t.Errorf("TombstoneEvent(-5): err = %v, want ErrInvalid", err)
	}
	if err := s.TombstoneEvent(999999); !errors.Is(err, ErrNotFound) {
		t.Errorf("TombstoneEvent(unknown): err = %v, want ErrNotFound", err)
	}
	// LoadEvents with an unknown batch fails at the FK constraint (documented behavior).
	if _, err := s.LoadEvents(999999, "sha256:x", []Event{
		c12event("2026-03-01T00:00:00Z", "k", "a", "b", "c", nil),
	}, nil); err == nil {
		t.Errorf("LoadEvents(unknown batch): err = %v, want a constraint error", err)
	}
	// requireLiveCase: associating to an unknown case is ErrNotFound.
	if _, err := s.AssociateBatchesToCase(999999, []int64{1}); !errors.Is(err, ErrNotFound) {
		t.Errorf("AssociateBatchesToCase(unknown case): err = %v, want ErrNotFound", err)
	}

	// requireBatch inside AssociateBatchesToCase: unknown batch id is ErrNotFound.
	lc, err := s.CreateCase("RequireBatch Case", "fixture")
	if err != nil {
		t.Fatalf("create case: %v", err)
	}
	if _, err := s.AssociateBatchesToCase(lc.ID, []int64{999999}); !errors.Is(err, ErrNotFound) {
		t.Errorf("AssociateBatchesToCase(unknown batch): err = %v, want ErrNotFound", err)
	}
	if _, err := s.AssociateTimeRangeToCase(999999, "2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z"); !errors.Is(err, ErrNotFound) {
		t.Errorf("AssociateTimeRangeToCase(unknown case): err = %v, want ErrNotFound", err)
	}
}

func TestC12StoreCorrelationValidation(t *testing.T) {
	s := openRW(t)
	c, err := s.CreateCase("Corr Validation", "fixture")
	if err != nil {
		t.Fatalf("create case: %v", err)
	}
	good := []correlate.SourceRef{{EventID: 1, OccurredAt: "2026-01-01T00:00:00Z"}}
	alt := []string{"benign synthetic explanation"}

	cases := []struct {
		name string
		row  correlate.Row
	}{
		{"empty metric", correlate.Row{SubjectA: "a", SubjectB: "b", Metric: "", Value: 1, Confidence: "low", Sources: good, Alternatives: alt}},
		{"unknown metric", correlate.Row{SubjectA: "a", SubjectB: "b", Metric: "bogus_metric", Value: 1, Confidence: "low", Sources: good, Alternatives: alt}},
		{"negative value", correlate.Row{SubjectA: "a", SubjectB: "b", Metric: correlate.MetricCooccurrence, Value: -1, Confidence: "low", Sources: good, Alternatives: alt}},
		{"invalid confidence", correlate.Row{SubjectA: "a", SubjectB: "b", Metric: correlate.MetricCooccurrence, Value: 1, Confidence: "extreme", Sources: good, Alternatives: alt}},
		{"confidence disagrees with rule", correlate.Row{SubjectA: "a", SubjectB: "b", Metric: correlate.MetricActorActionRepeat, Value: 50, Confidence: "low", Sources: good, Alternatives: alt}},
		{"no sources", correlate.Row{SubjectA: "a", SubjectB: "b", Metric: correlate.MetricCooccurrence, Value: 1, Confidence: "low", Sources: nil, Alternatives: alt}},
		{"no alternatives", correlate.Row{SubjectA: "a", SubjectB: "b", Metric: correlate.MetricCooccurrence, Value: 1, Confidence: "low", Sources: good, Alternatives: nil}},
	}
	for _, tc := range cases {
		if err := s.ReplaceCorrelations(c.ID, []correlate.Row{tc.row}); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", tc.name, err)
		}
	}
}

func TestC12StoreClosedStoreErrors(t *testing.T) {
	s := openRW(t)
	c, err := s.CreateCase("Closed Case", "fixture")
	if err != nil {
		t.Fatalf("create case: %v", err)
	}
	bid, err := s.BeginBatch("jsonl", "/synthetic/closed.jsonl", "sha256:closed", 1)
	if err != nil {
		t.Fatalf("begin batch: %v", err)
	}
	if _, err := s.LoadEvents(bid, "sha256:closed", []Event{
		c12event("2026-03-01T00:00:00Z", "k", "a", "b", "c", nil),
	}, nil); err != nil {
		t.Fatalf("load events: %v", err)
	}
	if _, err := s.CreateNote(c.ID, "author", "body"); err != nil {
		t.Fatalf("create note: %v", err)
	}
	if err := s.SetSetting("k", "v"); err != nil {
		t.Fatalf("set setting: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	calls := []struct {
		name string
		call func() error
	}{
		{"AppendAudit", func() error { return s.AppendAudit("a", "t", nil) }},
		{"AssociateBatchesToCase", func() error { _, err := s.AssociateBatchesToCase(c.ID, []int64{bid}); return err }},
		{"AssociateTimeRangeToCase", func() error {
			_, err := s.AssociateTimeRangeToCase(c.ID, "2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z")
			return err
		}},
		{"BeginBatch", func() error { _, err := s.BeginBatch("jsonl", "/synthetic/x.jsonl", "sha256:x", 1); return err }},
		{"CorrelationInput", func() error { _, err := s.CorrelationInput(c.ID); return err }},
		{"CountEventsByBatch", func() error { _, err := s.CountEventsByBatch(bid); return err }},
		{"CountEventsByCase", func() error { _, err := s.CountEventsByCase(c.ID); return err }},
		{"CountImportRecords", func() error { _, err := s.CountImportRecords(bid); return err }},
		{"CreateBookmark", func() error { _, err := s.CreateBookmark(1, "l"); return err }},
		{"CreateCase", func() error { _, err := s.CreateCase("t", "s"); return err }},
		{"CreateNote", func() error { _, err := s.CreateNote(c.ID, "a", "b"); return err }},
		{"DeleteBookmark", func() error { return s.DeleteBookmark(1) }},
		{"DeleteCase", func() error { return s.DeleteCase(c.ID) }},
		{"DeleteNote", func() error { return s.DeleteNote(1) }},
		{"FindDoneBatchBySHA", func() error { _, _, err := s.FindDoneBatchBySHA("sha256:closed"); return err }},
		{"FinishBatch", func() error { return s.FinishBatch(bid, "done", "{}") }},
		{"GetBatch", func() error { _, err := s.GetBatch(bid); return err }},
		{"GetCase", func() error { _, err := s.GetCase(c.ID, false); return err }},
		{"GetEvent", func() error { _, err := s.GetEvent(1); return err }},
		{"GetNote", func() error { _, err := s.GetNote(1, false); return err }},
		{"GetSetting", func() error { _, _, err := s.GetSetting("k"); return err }},
		{"GroupTimeline", func() error { _, err := s.GroupTimeline(TimelineFilter{}, "day"); return err }},
		{"ListAllFindings", func() error { _, err := s.ListAllFindings(10); return err }},
		{"ListAllNotes", func() error { _, err := s.ListAllNotes(10); return err }},
		{"ListAudit", func() error { _, err := s.ListAudit(10); return err }},
		{"ListBatches", func() error { _, err := s.ListBatches(); return err }},
		{"ListBookmarks", func() error { _, err := s.ListBookmarks(BookmarkFilter{}); return err }},
		{"ListCases", func() error { _, err := s.ListCases(false); return err }},
		{"ListCorrelations", func() error { _, err := s.ListCorrelations(c.ID); return err }},
		{"ListEntities", func() error { _, err := s.ListEntities(nil, 10); return err }},
		{"ListEntitiesForCase", func() error { _, err := s.ListEntitiesForCase(c.ID, 10); return err }},
		{"ListEntitiesWithCounts", func() error { _, err := s.ListEntitiesWithCounts(10); return err }},
		{"ListEventEntities", func() error { _, err := s.ListEventEntities(1); return err }},
		{"ListEventsByBatch", func() error { _, err := s.ListEventsByBatch(bid, 10); return err }},
		{"ListEventsByCase", func() error { _, err := s.ListEventsByCase(c.ID, 10); return err }},
		{"ListEvents", func() error { _, err := s.ListEvents(EventFilter{}); return err }},
		{"ListFindings", func() error { _, err := s.ListFindings(c.ID); return err }},
		{"ListImportRecords", func() error { _, err := s.ListImportRecords(bid, "", 10); return err }},
		{"ListNotes", func() error { _, err := s.ListNotes(c.ID, false); return err }},
		{"ListRunningBatches", func() error { _, err := s.ListRunningBatches(); return err }},
		{"ListSettings", func() error { _, err := s.ListSettings(); return err }},
		{"LoadEvents", func() error {
			_, err := s.LoadEvents(bid, "sha256:closed", []Event{c12event("2026-03-01T00:00:00Z", "k", "a", "b", "c", nil)}, nil)
			return err
		}},
		{"NoteHistory", func() error { _, err := s.NoteHistory(1); return err }},
		{"OriginalPathForBatch", func() error { _, _, err := s.OriginalPathForBatch(bid); return err }},
		{"ReplaceCorrelations", func() error { return s.ReplaceCorrelations(c.ID, nil) }},
		{"SearchEvents", func() error { _, _, err := s.SearchEvents(TimelineFilter{}); return err }},
		{"SetSetting", func() error { return s.SetSetting("k", "v") }},
		{"TombstoneEvent", func() error { return s.TombstoneEvent(1) }},
		{"UpdateCase", func() error { title := "x"; _, err := s.UpdateCase(c.ID, CaseUpdate{Title: &title}); return err }},
		{"UpdateNote", func() error { _, err := s.UpdateNote(1, "b"); return err }},
		{"RebuildFTS", func() error { return s.RebuildFTS() }},
		{"RecordEvidenceOriginal", func() error { return s.RecordEvidenceOriginal(bid, "/synthetic/p", 1, "sha256:x", "n") }},
		{"quickCheck", func() error { return s.quickCheck() }},
		{"needsMigration", func() error { _, err := s.needsMigration(); return err }},
		{"countFTSMatches", func() error { _, err := s.countFTSMatches("x"); return err }},
	}
	for _, tc := range calls {
		if err := tc.call(); err == nil {
			t.Errorf("%s after Close: err = nil, want error", tc.name)
		}
	}
}
