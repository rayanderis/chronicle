package store

// C12 coverage milestone, second pass: fills the remaining store gaps —
// pure helper branches, import-record ledger edges, entity read edges, case
// validation edges, read-only mutation guards, fail-closed correlation paths,
// audit detail marshalling, association edges and bookmark edges.
// All data is synthetic; nothing touches live systems.

import (
	"chronicle/internal/correlate"
	"errors"
	"math"
	"path/filepath"
	"testing"
)

// c12bRow builds a correlation row that satisfies the C06 acceptance contract;
// confidence is derived from the pure rule so the row passes validation.
func c12bRow(subjA, subjB string, value float64) correlate.Row {
	conf, _ := correlate.ConfidenceFor(correlate.MetricCooccurrence, value)
	return correlate.Row{
		SubjectA:   subjA,
		SubjectB:   subjB,
		Metric:     correlate.MetricCooccurrence,
		Value:      value,
		Confidence: conf,
		Sources: []correlate.SourceRef{
			{EventID: 1, OccurredAt: "2026-01-01T00:00:00Z", Actor: "alice", Action: "auth", Outcome: "ok"},
		},
		Alternatives: []string{"benign explanation: scheduled maintenance window"},
	}
}

// TestC12bPureHelperBranches exercises unexported helper branches the exported
// API alone does not reach: non-finite counts, JSON marshalling failures and
// the fail-closed correlation row validator.
func TestC12bPureHelperBranches(t *testing.T) {
	// formatCount collapses NaN/Inf to "0" and renders finite values plainly.
	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		if got := formatCount(bad); got != "0" {
			t.Errorf("formatCount(%v) = %q, want 0", bad, got)
		}
	}
	if got := formatCount(0); got != "0" {
		t.Errorf("formatCount(0) = %q", got)
	}
	if got := formatCount(3); got != "3" {
		t.Errorf("formatCount(3) = %q", got)
	}
	if got := formatCount(2.5); got != "2.5" {
		t.Errorf("formatCount(2.5) = %q", got)
	}

	// marshalJSONNonNil: nil renders as "[]", unmarshalable values fail.
	if got, err := marshalJSONNonNil(nil); err != nil || got != "[]" {
		t.Errorf("marshalJSONNonNil(nil) = %q, %v", got, err)
	}
	if got, err := marshalJSONNonNil([]string{"a"}); err != nil || got != `["a"]` {
		t.Errorf("marshalJSONNonNil slice = %q, %v", got, err)
	}
	if _, err := marshalJSONNonNil(make(chan int)); err == nil {
		t.Error("marshalJSONNonNil accepted an unmarshalable value")
	}

	// decodeJSONNonNil: empty/null decode to nil, valid fills, malformed fails closed.
	var out []string
	if err := decodeJSONNonNil("", &out); err != nil || out != nil {
		t.Errorf("decodeJSONNonNil empty = %v, %v", out, err)
	}
	if err := decodeJSONNonNil("null", &out); err != nil || out != nil {
		t.Errorf("decodeJSONNonNil null = %v, %v", out, err)
	}
	if err := decodeJSONNonNil(`["a","b"]`, &out); err != nil || len(out) != 2 || out[0] != "a" || out[1] != "b" {
		t.Errorf("decodeJSONNonNil valid = %v, %v", out, err)
	}
	if err := decodeJSONNonNil("{bad", &out); err == nil {
		t.Error("decodeJSONNonNil accepted malformed JSON")
	}

	// nullString: empty string maps to SQL NULL.
	if nullString("") != nil {
		t.Error(`nullString("") is not nil`)
	}
	if v := nullString("x"); v != "x" {
		t.Errorf(`nullString("x") = %v`, v)
	}

	// marshalDetail: nil -> "{}", pre-marshalled JSON strings pass through
	// after parse validation, malformed strings and unmarshalable values fail.
	if got, err := marshalDetail(nil); err != nil || got != "{}" {
		t.Errorf("marshalDetail(nil) = %q, %v", got, err)
	}
	if got, err := marshalDetail(`{"k":1}`); err != nil || got != `{"k":1}` {
		t.Errorf("marshalDetail string = %q, %v", got, err)
	}
	if _, err := marshalDetail("not json"); err == nil {
		t.Error("marshalDetail accepted a malformed JSON string")
	}
	if _, err := marshalDetail(make(chan int)); err == nil {
		t.Error("marshalDetail accepted an unmarshalable value")
	}
	if got, err := marshalDetail(map[string]any{"a": 1}); err != nil || got != `{"a":1}` {
		t.Errorf("marshalDetail map = %q, %v", got, err)
	}

	// clampLimit: <=0 -> 1000, >10000 -> 10000, otherwise passthrough.
	if clampLimit(0) != 1000 || clampLimit(-5) != 1000 || clampLimit(20000) != 10000 || clampLimit(50) != 50 {
		t.Error("clampLimit clamped incorrectly")
	}

	// validateCorrelationRow: fail-closed C06 contract.
	base := c12bRow("acct:alice", "host:vm02", 12)
	if err := validateCorrelationRow(0, base); err != nil {
		t.Fatalf("valid row was rejected: %v", err)
	}
	muts := []func(correlate.Row) correlate.Row{
		func(r correlate.Row) correlate.Row { r.SubjectA = "   "; return r },
		func(r correlate.Row) correlate.Row { r.SubjectB = ""; return r },
		func(r correlate.Row) correlate.Row { r.Metric = "bogus-metric"; return r },
		func(r correlate.Row) correlate.Row { r.Value = math.NaN(); return r },
		func(r correlate.Row) correlate.Row { r.Value = math.Inf(1); return r },
		func(r correlate.Row) correlate.Row { r.Value = -1; return r },
		func(r correlate.Row) correlate.Row { r.Confidence = "bogus"; return r },
		func(r correlate.Row) correlate.Row {
			other := correlate.ConfidenceLow
			if r.Confidence == correlate.ConfidenceLow {
				other = correlate.ConfidenceHigh
			}
			r.Confidence = other
			return r
		},
		func(r correlate.Row) correlate.Row { r.Sources = nil; return r },
		func(r correlate.Row) correlate.Row { r.Alternatives = nil; return r },
		func(r correlate.Row) correlate.Row { r.Alternatives = []string{"   "}; return r },
	}
	for i, m := range muts {
		if err := validateCorrelationRow(i, m(base)); err == nil || !errors.Is(err, ErrInvalid) {
			t.Errorf("mutation %d: err = %v, want ErrInvalid", i, err)
		}
	}
}

// TestC12bReadOnlyMutationGuards verifies every mutating API fails with
// ErrReadOnly on a read-only handle, and that the unguarded entity writer
// still fails at the SQLite layer.
func TestC12bReadOnlyMutationGuards(t *testing.T) {
	path := filepath.Join(t.TempDir(), "chronicle.db")
	rw, err := Open(Options{Path: path, Now: fixedNow})
	if err != nil {
		t.Fatalf("open rw: %v", err)
	}
	rw.Close()

	ro, err := Open(Options{Path: path, ReadOnly: true, Actor: "auditor"})
	if err != nil {
		t.Fatalf("open read-only: %v", err)
	}
	defer ro.Close()

	writes := map[string]func() error{
		"BeginBatch":             func() error { _, err := ro.BeginBatch("jsonl", "/synthetic/x.jsonl", "sha256:x", 1); return err },
		"FinishBatch":            func() error { return ro.FinishBatch(1, BatchDone, "{}") },
		"AddImportRecords":       func() error { return ro.AddImportRecords(1, []InsertResult{{Locator: "line:1", Status: RecordOK}}) },
		"RecordEvidenceOriginal": func() error { return ro.RecordEvidenceOriginal(1, "/synthetic/o", 1, "sha256:o", "o") },
		"LoadEvents": func() error {
			_, err := ro.LoadEvents(1, "sha256:x", []Event{{OccurredAt: "2026-01-01T00:00:00Z", Kind: "login", Actor: "a", Action: "auth", Outcome: "ok"}}, nil)
			return err
		},
		"AssociateBatchesToCase": func() error { _, err := ro.AssociateBatchesToCase(1, []int64{1}); return err },
		"AssociateTimeRangeToCase": func() error {
			_, err := ro.AssociateTimeRangeToCase(1, "2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z")
			return err
		},
		"ReplaceCorrelations": func() error { return ro.ReplaceCorrelations(1, []correlate.Row{c12bRow("a", "b", 5)}) },
		"TombstoneEvent":      func() error { return ro.TombstoneEvent(1) },
		"CreateBookmark":      func() error { _, err := ro.CreateBookmark(1, "x"); return err },
		"DeleteBookmark":      func() error { return ro.DeleteBookmark(1) },
		"SetSetting":          func() error { return ro.SetSetting("k", "v") },
		"AppendAudit":         func() error { return ro.AppendAudit("action", "target", nil) },
		"RebuildFTS":          func() error { return ro.RebuildFTS() },
	}
	for name, fn := range writes {
		if err := fn(); err == nil {
			t.Errorf("%s succeeded on a read-only store", name)
		} else if !errors.Is(err, ErrReadOnly) {
			t.Errorf("%s: err = %v, want ErrReadOnly", name, err)
		}
	}

	// UpsertEntities is intentionally unguarded at the store layer; the
	// read-only SQLite connection must still reject the write.
	caseID := int64(1)
	if err := ro.UpsertEntities(nil, &caseID, 0, []EntityRef{{Type: "account", Name: "ro", Role: "user"}}, "2026-01-01T00:00:00Z"); err == nil {
		t.Error("UpsertEntities succeeded on a read-only store")
	}
}

// TestC12bCaseValidationEdges covers case lifecycle validation: blank titles,
// unknown ids, invalid statuses, closed_at transitions and tombstone visibility.
func TestC12bCaseValidationEdges(t *testing.T) {
	s := openRW(t)

	// Blank title is rejected.
	if _, err := s.CreateCase("   ", ""); err == nil || !errors.Is(err, ErrInvalid) {
		t.Errorf("CreateCase blank title: err = %v, want ErrInvalid", err)
	}

	c, err := s.CreateCase("live case", "summary")
	if err != nil {
		t.Fatalf("CreateCase: %v", err)
	}

	// Unknown ids are ErrNotFound everywhere.
	if _, err := s.UpdateCase(9999, CaseUpdate{Title: strptr("x")}); err == nil || !errors.Is(err, ErrNotFound) {
		t.Errorf("UpdateCase unknown: err = %v, want ErrNotFound", err)
	}
	if err := s.DeleteCase(9999); err == nil || !errors.Is(err, ErrNotFound) {
		t.Errorf("DeleteCase unknown: err = %v, want ErrNotFound", err)
	}
	if _, err := s.GetCase(9999, false); err == nil || !errors.Is(err, ErrNotFound) {
		t.Errorf("GetCase unknown: err = %v, want ErrNotFound", err)
	}

	// Invalid status and blank title are rejected.
	if _, err := s.UpdateCase(c.ID, CaseUpdate{Status: strptr("paused")}); err == nil || !errors.Is(err, ErrInvalid) {
		t.Errorf("UpdateCase bad status: err = %v, want ErrInvalid", err)
	}
	if _, err := s.UpdateCase(c.ID, CaseUpdate{Title: strptr("  ")}); err == nil || !errors.Is(err, ErrInvalid) {
		t.Errorf("UpdateCase blank title: err = %v, want ErrInvalid", err)
	}

	// open -> closed sets closed_at; readonly keeps it; reopening clears it.
	got, err := s.UpdateCase(c.ID, CaseUpdate{Status: strptr(StatusClosed)})
	if err != nil || got.ClosedAt == nil {
		t.Fatalf("close transition: %+v, %v", got, err)
	}
	got, err = s.UpdateCase(c.ID, CaseUpdate{Status: strptr(StatusReadonly)})
	if err != nil || got.ClosedAt == nil {
		t.Fatalf("readonly transition: %+v, %v", got, err)
	}
	got, err = s.UpdateCase(c.ID, CaseUpdate{Status: strptr(StatusOpen)})
	if err != nil || got.ClosedAt != nil {
		t.Fatalf("reopen transition: %+v, %v", got, err)
	}

	// Title-only update applies.
	got, err = s.UpdateCase(c.ID, CaseUpdate{Title: strptr("renamed")})
	if err != nil || got.Title != "renamed" {
		t.Fatalf("title update: %+v, %v", got, err)
	}

	// Delete is a tombstone: double delete is ErrNotFound, tombstones are
	// only visible with includeDeleted, and updates fail closed.
	if err := s.DeleteCase(c.ID); err != nil {
		t.Fatalf("DeleteCase: %v", err)
	}
	if err := s.DeleteCase(c.ID); err == nil || !errors.Is(err, ErrNotFound) {
		t.Errorf("double delete: err = %v, want ErrNotFound", err)
	}
	tomb, err := s.GetCase(c.ID, true)
	if err != nil || tomb.DeletedAt == nil {
		t.Fatalf("tombstone fetch: %+v, %v", tomb, err)
	}
	if _, err := s.GetCase(c.ID, false); err == nil || !errors.Is(err, ErrNotFound) {
		t.Errorf("GetCase hidden tombstone: err = %v, want ErrNotFound", err)
	}
	if _, err := s.UpdateCase(c.ID, CaseUpdate{Title: strptr("x")}); err == nil || !errors.Is(err, ErrNotFound) {
		t.Errorf("UpdateCase tombstoned: err = %v, want ErrNotFound", err)
	}
	live, err := s.ListCases(false)
	if err != nil || len(live) != 0 {
		t.Errorf("ListCases live = %+v, %v", live, err)
	}
	deleted, err := s.ListCases(true)
	if err != nil || len(deleted) != 1 {
		t.Errorf("ListCases deleted = %+v, %v", deleted, err)
	}
}

// TestC12bImportRecordEdges covers the import ledger: mixed statuses, status
// filters, limits, sha lookup, original-path bookkeeping and empty loads.
func TestC12bImportRecordEdges(t *testing.T) {
	s, caseID, bid := c12seed(t)
	evs, err := s.ListEventsByBatch(bid, 0)
	if err != nil || len(evs) < 2 {
		t.Fatalf("seed events: %d, %v", len(evs), err)
	}

	// Empty results are a no-op.
	if err := s.AddImportRecords(bid, nil); err != nil {
		t.Fatalf("AddImportRecords nil: %v", err)
	}
	before, err := s.CountImportRecords(bid)
	if err != nil {
		t.Fatalf("CountImportRecords: %v", err)
	}

	// Add records with mixed statuses; event_id stored only when > 0.
	if err := s.AddImportRecords(bid, []InsertResult{
		{Locator: "line:101", Status: RecordOK, EventID: evs[0].ID},
		{Locator: "line:102", Status: RecordSkippedDup, EventID: evs[1].ID},
		{Locator: "line:103", Status: RecordQuarantined, EventID: 0},
	}); err != nil {
		t.Fatalf("AddImportRecords: %v", err)
	}
	after, err := s.CountImportRecords(bid)
	if err != nil {
		t.Fatalf("CountImportRecords: %v", err)
	}
	if after[RecordOK]-before[RecordOK] != 1 || after[RecordSkippedDup]-before[RecordSkippedDup] != 1 || after[RecordQuarantined]-before[RecordQuarantined] != 1 {
		t.Errorf("record counts before=%v after=%v", before, after)
	}

	// Status filter and limits.
	okRecs, err := s.ListImportRecords(bid, RecordOK, 0)
	if err != nil {
		t.Fatalf("ListImportRecords ok: %v", err)
	}
	var foundOK bool
	for _, r := range okRecs {
		if r.Locator == "line:101" {
			foundOK = true
			if r.EventID == nil || *r.EventID != evs[0].ID {
				t.Errorf("record event_id = %v, want 42", r.EventID)
			}
			if r.Error != nil {
				t.Errorf("record error = %v, want nil", *r.Error)
			}
		}
	}
	if !foundOK {
		t.Error("line:101 not listed")
	}
	if recs, err := s.ListImportRecords(bid, "no-such-status", 10); err != nil || len(recs) != 0 {
		t.Errorf("unknown status filter = %+v, %v", recs, err)
	}
	allRecs, err := s.ListImportRecords(bid, "", -1)
	if err != nil {
		t.Fatalf("ListImportRecords all: %v", err)
	}
	if len(allRecs) < 3 {
		t.Errorf("expected at least 3 records, got %d", len(allRecs))
	}

	// FindDoneBatchBySHA: empty/unknown sha finds nothing; the seed sha does.
	if _, found, err := s.FindDoneBatchBySHA(""); err != nil || found {
		t.Errorf("empty sha: found=%v err=%v", found, err)
	}
	if _, found, err := s.FindDoneBatchBySHA("sha256:unknown"); err != nil || found {
		t.Errorf("unknown sha: found=%v err=%v", found, err)
	}
	if b, found, err := s.FindDoneBatchBySHA("sha256:c12feed"); err != nil || !found || b.ID != bid {
		t.Errorf("seed sha: found=%v err=%v", found, err)
	}

	// GetBatch unknown id is ErrNotFound.
	if _, err := s.GetBatch(bid + 9999); err == nil || !errors.Is(err, ErrNotFound) {
		t.Errorf("GetBatch unknown: err = %v, want ErrNotFound", err)
	}

	// Original path bookkeeping.
	if p, ok, err := s.OriginalPathForBatch(bid); err != nil || ok || p != "" {
		t.Errorf("OriginalPathForBatch before = %q, %v, %v", p, ok, err)
	}
	if err := s.RecordEvidenceOriginal(bid, "/synthetic/original.jsonl", 42, "sha256:orig", "original.jsonl"); err != nil {
		t.Fatalf("RecordEvidenceOriginal: %v", err)
	}
	if p, ok, err := s.OriginalPathForBatch(bid); err != nil || !ok || p != "/synthetic/original.jsonl" {
		t.Errorf("OriginalPathForBatch after = %q, %v, %v", p, ok, err)
	}
	if p, ok, err := s.OriginalPathForBatch(bid + 9999); err != nil || ok || p != "" {
		t.Errorf("OriginalPathForBatch unknown = %q, %v, %v", p, ok, err)
	}

	// LoadEvents with nothing to load is a clean no-op.
	res, err := s.LoadEvents(bid+12345, "sha256:empty", nil, nil)
	if err != nil || len(res) != 0 {
		t.Errorf("empty LoadEvents = %+v, %v", res, err)
	}

	// Batch/case event counts and lists.
	if n, err := s.CountEventsByBatch(bid); err != nil || n != 3 {
		t.Errorf("CountEventsByBatch = %d, %v", n, err)
	}
	if n, err := s.CountEventsByBatch(bid + 9999); err != nil || n != 0 {
		t.Errorf("CountEventsByBatch unknown = %d, %v", n, err)
	}
	if evs, err := s.ListEventsByBatch(bid, 0); err != nil || len(evs) != 3 {
		t.Errorf("ListEventsByBatch = %d, %v", len(evs), err)
	}
	if evs, err := s.ListEventsByBatch(bid, 2); err != nil || len(evs) != 2 {
		t.Errorf("ListEventsByBatch limited = %d, %v", len(evs), err)
	}
	if evs, err := s.ListEventsByBatch(bid+9999, 0); err != nil || len(evs) != 0 {
		t.Errorf("ListEventsByBatch unknown = %d, %v", len(evs), err)
	}
	if evs, err := s.ListEventsByCase(caseID, 0); err != nil || len(evs) != 3 {
		t.Errorf("ListEventsByCase = %d, %v", len(evs), err)
	}
	if evs, err := s.ListEventsByCase(caseID+9999, 0); err != nil || len(evs) != 0 {
		t.Errorf("ListEventsByCase unknown = %d, %v", len(evs), err)
	}
}

// TestC12bEntityReadEdges covers event filter branches, GetEvent tombstone
// semantics, entity link reads and entity count aggregation.
func TestC12bEntityReadEdges(t *testing.T) {
	s, caseID, bid := c12seed(t)

	// ListEvents filters: kind, batch, case, limit.
	byKind, err := s.ListEvents(EventFilter{Kind: "login"})
	if err != nil || len(byKind) != 2 {
		t.Errorf("ListEvents kind=login = %d, %v", len(byKind), err)
	}
	byBatch, err := s.ListEvents(EventFilter{BatchID: bid})
	if err != nil || len(byBatch) != 3 {
		t.Errorf("ListEvents batch = %d, %v", len(byBatch), err)
	}
	byCase, err := s.ListEvents(EventFilter{CaseID: &caseID})
	if err != nil || len(byCase) != 3 {
		t.Errorf("ListEvents case = %d, %v", len(byCase), err)
	}
	limited, err := s.ListEvents(EventFilter{Limit: 2})
	if err != nil || len(limited) != 2 {
		t.Errorf("ListEvents limited = %d, %v", len(limited), err)
	}
	negLimit, err := s.ListEvents(EventFilter{Limit: -1})
	if err != nil || len(negLimit) != 3 {
		t.Errorf("ListEvents negative limit = %d, %v", len(negLimit), err)
	}
	noMatch, err := s.ListEvents(EventFilter{Kind: "no-such-kind"})
	if err != nil || len(noMatch) != 0 {
		t.Errorf("ListEvents no match = %d, %v", len(noMatch), err)
	}

	// GetEvent: live found, unknown and tombstoned are ErrNotFound.
	liveID := byCase[0].ID
	if ev, err := s.GetEvent(liveID); err != nil || ev.ID != liveID {
		t.Errorf("GetEvent live = %+v, %v", ev, err)
	}
	if _, err := s.GetEvent(999999); err == nil || !errors.Is(err, ErrNotFound) {
		t.Errorf("GetEvent unknown: err = %v, want ErrNotFound", err)
	}
	if err := s.TombstoneEvent(liveID); err != nil {
		t.Fatalf("TombstoneEvent: %v", err)
	}
	if _, err := s.GetEvent(liveID); err == nil || !errors.Is(err, ErrNotFound) {
		t.Errorf("GetEvent tombstoned: err = %v, want ErrNotFound", err)
	}
	live, err := s.ListEvents(EventFilter{})
	if err != nil || len(live) != 2 {
		t.Errorf("ListEvents after tombstone = %d, %v", len(live), err)
	}

	// Event links: the seeded alice event carries one link.
	links, err := s.ListEventEntities(byCase[0].ID)
	if err != nil || len(links) != 1 || links[0].Type != "account" || links[0].Name != "alice" {
		t.Errorf("ListEventEntities = %+v, %v", links, err)
	}
	if links, err := s.ListEventEntities(999999); err != nil || len(links) != 0 {
		t.Errorf("ListEventEntities unknown = %+v, %v", links, err)
	}

	// Entity read paths: case-scoped, global, with counts.
	ents, err := s.ListEntitiesForCase(caseID, 0)
	if err != nil || len(ents) != 2 {
		t.Errorf("ListEntitiesForCase = %+v, %v", ents, err)
	}
	if ents, err := s.ListEntitiesForCase(caseID+9999, 0); err != nil || len(ents) != 0 {
		t.Errorf("ListEntitiesForCase unknown = %+v, %v", ents, err)
	}
	if ents, err := s.ListEntities(nil, 0); err != nil || len(ents) != 2 {
		t.Errorf("ListEntities global = %+v, %v", ents, err)
	}
	counts, err := s.ListEntitiesWithCounts(0)
	if err != nil || len(counts) != 2 {
		t.Errorf("ListEntitiesWithCounts = %+v, %v", counts, err)
	}
	total := int64(0)
	for _, c := range counts {
		total += c.EventCount
	}
	if total != 2 {
		t.Errorf("total linked events = %d, want 2 (one seeded link tombstoned)", total)
	}

	// Case-scoped entities: ListEntities filters entities.case_id, which
	// stays NULL until a case claims entity rows directly (C04 D-11).
	if err := s.UpsertEntities(nil, &caseID, 0, []EntityRef{{Type: "account", Name: "carol", Role: "user"}}, "2026-01-01T00:00:00Z"); err != nil {
		t.Fatalf("UpsertEntities case-scoped: %v", err)
	}
	if ents, err := s.ListEntities(&caseID, 0); err != nil || len(ents) != 1 || ents[0].Name != "carol" {
		t.Errorf("ListEntities case-scoped = %+v, %v", ents, err)
	}
	if counts, err := s.ListEntitiesWithCounts(1); err != nil || len(counts) != 1 {
		t.Errorf("ListEntitiesWithCounts limited = %+v, %v", counts, err)
	}
}

// TestC12bCorrelateValidationAndCorruption covers case_id guards, the
// fail-closed correlation write path, corruption handling and repair.
func TestC12bCorrelateValidationAndCorruption(t *testing.T) {
	s, caseID, _ := c12seed(t)

	// case_id guards reject non-positive ids.
	if _, err := s.ListCorrelations(0); err == nil || !errors.Is(err, ErrInvalid) {
		t.Errorf("ListCorrelations(0): err = %v, want ErrInvalid", err)
	}
	if _, err := s.ListFindings(0); err == nil || !errors.Is(err, ErrInvalid) {
		t.Errorf("ListFindings(0): err = %v, want ErrInvalid", err)
	}
	if _, err := s.CorrelationInput(0); err == nil || !errors.Is(err, ErrInvalid) {
		t.Errorf("CorrelationInput(0): err = %v, want ErrInvalid", err)
	}
	if err := s.ReplaceCorrelations(0, nil); err == nil || !errors.Is(err, ErrInvalid) {
		t.Errorf("ReplaceCorrelations(0): err = %v, want ErrInvalid", err)
	}

	// Row validation is fail-closed before any write.
	bad := c12bRow("acct:x", "host:y", 5)
	bad.Metric = "bogus-metric"
	if err := s.ReplaceCorrelations(caseID, []correlate.Row{bad}); err == nil || !errors.Is(err, ErrInvalid) {
		t.Errorf("ReplaceCorrelations bad metric: err = %v, want ErrInvalid", err)
	}
	row := c12bRow("acct:x", "host:y", 5)
	if err := s.ReplaceCorrelations(caseID, []correlate.Row{row, row}); err == nil || !errors.Is(err, ErrInvalid) {
		t.Errorf("ReplaceCorrelations duplicate: err = %v, want ErrInvalid", err)
	}

	// Happy path: write, read back, findings derived.
	if err := s.ReplaceCorrelations(caseID, []correlate.Row{row}); err != nil {
		t.Fatalf("ReplaceCorrelations: %v", err)
	}
	got, err := s.ListCorrelations(caseID)
	if err != nil || len(got) != 1 || len(got[0].Sources) != 1 || len(got[0].Alternatives) != 1 {
		t.Fatalf("ListCorrelations = %+v, %v", got, err)
	}
	if _, err := s.ListFindings(caseID); err != nil {
		t.Errorf("ListFindings: %v", err)
	}

	// Corrupt stored sources behind the store's back: the read path must fail
	// closed, and a replacement must repair it.
	if err := s.DB().Exec("UPDATE correlations SET sources_json = '{bad' WHERE case_id = ?", caseID); err != nil {
		t.Fatalf("corrupt: %v", err)
	}
	if _, err := s.ListCorrelations(caseID); err == nil {
		t.Error("corrupted row was served without error")
	}
	if err := s.ReplaceCorrelations(caseID, []correlate.Row{row}); err != nil {
		t.Fatalf("repair replace: %v", err)
	}
	if _, err := s.ListCorrelations(caseID); err != nil {
		t.Errorf("after repair: %v", err)
	}

	// CorrelationInput excludes tombstoned events.
	input, err := s.CorrelationInput(caseID)
	if err != nil || len(input) != 3 {
		t.Errorf("CorrelationInput = %d, %v", len(input), err)
	}
	empty, err := s.CorrelationInput(caseID + 9999)
	if err != nil || len(empty) != 0 {
		t.Errorf("CorrelationInput unknown = %d, %v", len(empty), err)
	}
}

// TestC12bAssociationEdges covers batch/case association error paths and the
// time-range association happy path.
func TestC12bAssociationEdges(t *testing.T) {
	s, caseID, bid := c12seed(t)

	// Unknown batch and unknown case fail closed.
	if _, err := s.AssociateBatchesToCase(caseID, []int64{bid + 9999}); err == nil {
		t.Error("AssociateBatchesToCase unknown batch succeeded")
	}
	dead, err := s.CreateCase("to delete", "")
	if err != nil {
		t.Fatalf("CreateCase: %v", err)
	}
	if err := s.DeleteCase(dead.ID); err != nil {
		t.Fatalf("DeleteCase: %v", err)
	}
	if _, err := s.AssociateBatchesToCase(dead.ID, []int64{bid}); err == nil {
		t.Error("AssociateBatchesToCase tombstoned case succeeded")
	}
	if _, err := s.AssociateTimeRangeToCase(dead.ID, "2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z"); err == nil {
		t.Error("AssociateTimeRangeToCase tombstoned case succeeded")
	}

	// Malformed range timestamps fail closed.
	if _, err := s.AssociateTimeRangeToCase(caseID, "not-a-time", "2026-01-02T00:00:00Z"); err == nil {
		t.Error("AssociateTimeRangeToCase bad from accepted")
	}
	if _, err := s.AssociateTimeRangeToCase(caseID, "2026-01-01T00:00:00Z", "not-a-time"); err == nil {
		t.Error("AssociateTimeRangeToCase bad to accepted")
	}
	if _, err := s.AssociateTimeRangeToCase(caseID+9999, "2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z"); err == nil {
		t.Error("AssociateTimeRangeToCase unknown case succeeded")
	}

	// A new batch loaded into the same store starts unassociated; the range
	// association links exactly the events inside the window.
	bid2, err := s.BeginBatch("jsonl", "/synthetic/range.jsonl", "sha256:range", 10)
	if err != nil {
		t.Fatalf("BeginBatch: %v", err)
	}
	if _, err := s.LoadEvents(bid2, "sha256:range", []Event{
		c12event("2026-01-02T12:00:00Z", "login", "erin", "auth", "ok", nil),
	}, nil); err != nil {
		t.Fatalf("LoadEvents: %v", err)
	}
	n, err := s.AssociateTimeRangeToCase(caseID, "2026-01-01T00:00:00Z", "2026-01-03T00:00:00Z")
	if err != nil || n != 1 {
		t.Fatalf("range association n=%d err=%v", n, err)
	}
	if err := s.FinishBatch(bid2, BatchDone, `{"loaded":1}`); err != nil {
		t.Fatalf("FinishBatch: %v", err)
	}
	if n, err := s.CountEventsByCase(caseID); err != nil || n != 4 {
		t.Errorf("CountEventsByCase after range association = %d, %v", n, err)
	}
}

// TestC12bAuditDetailAndClamps covers audit detail marshalling through the
// public API, settings validation and count helpers.
func TestC12bAuditDetailAndClamps(t *testing.T) {
	s, caseID, _ := c12seed(t)

	// Settings validation and round-trip.
	if err := s.SetSetting("", "v"); err == nil {
		t.Error("SetSetting empty key succeeded")
	}
	if err := s.SetSetting("c12b.key", "value-1"); err != nil {
		t.Fatalf("SetSetting: %v", err)
	}
	if err := s.SetSetting("c12b.key", "value-2"); err != nil {
		t.Fatalf("SetSetting overwrite: %v", err)
	}
	if v, ok, err := s.GetSetting("c12b.key"); err != nil || !ok || v != "value-2" {
		t.Errorf("GetSetting = %q, %v, %v", v, ok, err)
	}
	if v, ok, err := s.GetSetting("c12b.missing"); err != nil || ok || v != "" {
		t.Errorf("GetSetting missing = %q, %v, %v", v, ok, err)
	}
	settings, err := s.ListSettings()
	if err != nil {
		t.Fatalf("ListSettings: %v", err)
	}
	if settings["c12b.key"] != "value-2" {
		t.Errorf("ListSettings missing key: %v", settings)
	}

	// Audit detail marshalling through the public API.
	if err := s.AppendAudit("c12b.detail", "target", map[string]any{"n": 1}); err != nil {
		t.Fatalf("AppendAudit map: %v", err)
	}
	if err := s.AppendAudit("c12b.detail", "target", `{"pre":"marshalled"}`); err != nil {
		t.Fatalf("AppendAudit string: %v", err)
	}
	if err := s.AppendAudit("c12b.detail", "target", "not json"); err == nil {
		t.Error("AppendAudit accepted a malformed JSON string")
	}
	if err := s.AppendAudit("c12b.detail", "target", make(chan int)); err == nil {
		t.Error("AppendAudit accepted an unmarshalable value")
	}

	entries, err := s.ListAudit(0)
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	// Insertion order: ids ascending.
	for i := 1; i < len(entries); i++ {
		if entries[i].ID <= entries[i-1].ID {
			t.Fatalf("ListAudit not in id order at %d", i)
		}
	}
	var detailOK bool
	for _, e := range entries {
		if e.Action == "c12b.detail" && e.DetailJSON == `{"pre":"marshalled"}` {
			detailOK = true
		}
	}
	if !detailOK {
		t.Error("pre-marshalled audit detail not stored verbatim")
	}
	limited, err := s.ListAudit(1)
	if err != nil || len(limited) != 1 {
		t.Errorf("ListAudit(1) = %d entries, %v", len(limited), err)
	}

	// CountEventsByCase on a case with no events.
	if n, err := s.CountEventsByCase(caseID + 9999); err != nil || n != 0 {
		t.Errorf("CountEventsByCase empty = %d, %v", n, err)
	}
}

// TestC12bBookmarkEdges covers bookmark validation, tombstones and filters.
func TestC12bBookmarkEdges(t *testing.T) {
	s, caseID, _ := c12seed(t)

	// Non-positive event id is rejected.
	if _, err := s.CreateBookmark(0, "x"); err == nil {
		t.Error("CreateBookmark(0) succeeded")
	}
	if _, err := s.CreateBookmark(-1, "x"); err == nil {
		t.Error("CreateBookmark(-1) succeeded")
	}
	// Unknown event is ErrNotFound.
	if _, err := s.CreateBookmark(999999, "x"); err == nil {
		t.Error("CreateBookmark unknown event succeeded")
	}

	// Live event: bookmark inherits the event's case and trims the label.
	events, err := s.ListEvents(EventFilter{CaseID: &caseID})
	if err != nil || len(events) == 0 {
		t.Fatalf("ListEvents: %v", err)
	}
	bm, err := s.CreateBookmark(events[0].ID, "  keep me  ")
	if err != nil {
		t.Fatalf("CreateBookmark: %v", err)
	}
	if bm.Label != "keep me" {
		t.Errorf("label not trimmed: %q", bm.Label)
	}
	if bm.CaseID == nil || *bm.CaseID != caseID {
		t.Errorf("case_id not inherited: %+v", bm)
	}

	// Filters: by case and by event.
	byCase, err := s.ListBookmarks(BookmarkFilter{CaseID: &caseID})
	if err != nil || len(byCase) != 1 {
		t.Errorf("ListBookmarks by case = %+v, %v", byCase, err)
	}
	eid := events[0].ID
	byEvent, err := s.ListBookmarks(BookmarkFilter{EventID: &eid})
	if err != nil || len(byEvent) != 1 {
		t.Errorf("ListBookmarks by event = %+v, %v", byEvent, err)
	}
	unknownEvent := int64(999999)
	none, err := s.ListBookmarks(BookmarkFilter{EventID: &unknownEvent})
	if err != nil || len(none) != 0 {
		t.Errorf("ListBookmarks no match = %+v, %v", none, err)
	}

	// Delete tombstones; double delete is ErrNotFound.
	if err := s.DeleteBookmark(bm.ID); err != nil {
		t.Fatalf("DeleteBookmark: %v", err)
	}
	if err := s.DeleteBookmark(bm.ID); err == nil || !errors.Is(err, ErrNotFound) {
		t.Errorf("double delete: err = %v, want ErrNotFound", err)
	}
	if err := s.DeleteBookmark(0); err == nil {
		t.Error("DeleteBookmark(0) succeeded")
	}
	live, err := s.ListBookmarks(BookmarkFilter{})
	if err != nil || len(live) != 0 {
		t.Errorf("ListBookmarks after delete = %+v, %v", live, err)
	}
}
