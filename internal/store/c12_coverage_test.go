package store

// C12 coverage milestone: direct store-level tests for the read/write API
// surface that previously had no dedicated store tests (entities.go,
// imports.go batch bookkeeping, counters.go, correlate.go read paths,
// audit detail marshalling, clamp helpers). All data is synthetic.

import (
	"chronicle/internal/correlate"
	"errors"
	"math"
	"strings"
	"testing"
)

// c12seed opens a fresh RW store, creates one live case, one running batch,
// loads three live events (two distinct entities) plus one quarantined
// record, finishes the batch done, and associates the batch to the case.
// Returns the store, case id and batch id.
func c12seed(t *testing.T) (*Store, int64, int64) {
	t.Helper()
	s := openRW(t)
	c, err := s.CreateCase("C12 Synthetic Case", "fixture")
	if err != nil {
		t.Fatalf("create case: %v", err)
	}
	bid, err := s.BeginBatch("jsonl", "/synthetic/c12.jsonl", "sha256:c12feed", 3)
	if err != nil {
		t.Fatalf("begin batch: %v", err)
	}
	events := []Event{
		c12event("2026-01-01T00:00:00Z", "login", "alice", "auth", "ok",
			[]EntityRef{{Type: "account", Name: "alice", Role: "user"}}),
		c12event("2026-01-02T00:00:00Z", "write", "bob", "fs", "ok",
			[]EntityRef{{Type: "host", Name: "vm02", Role: "host"}}),
		c12event("2026-01-03T00:00:00Z", "login", "alice", "auth", "fail",
			[]EntityRef{{Type: "account", Name: "alice", Role: "user"}}),
	}
	if _, err := s.LoadEvents(bid, "sha256:c12feed", events,
		[]Quarantine{{Locator: "line:9", Reason: "synthetic bad row"}}); err != nil {
		t.Fatalf("load events: %v", err)
	}
	if err := s.RebuildFTS(); err != nil {
		t.Fatalf("rebuild fts: %v", err)
	}
	if err := s.FinishBatch(bid, BatchDone, `{"ingested":3}`); err != nil {
		t.Fatalf("finish batch: %v", err)
	}
	if _, err := s.AssociateBatchesToCase(c.ID, []int64{bid}); err != nil {
		t.Fatalf("associate: %v", err)
	}
	return s, c.ID, bid
}

// c12event builds a normalized Event candidate for tests.
func c12event(occurredAt, kind, actor, action, outcome string, ents []EntityRef) Event {
	return Event{
		OccurredAt:    occurredAt,
		ContentHash:   "synthetic-" + occurredAt + "-" + kind + "-" + actor + "-" + action + "-" + outcome,
		SourceLocator: "line:" + occurredAt + "/" + actor,
		TimePrecision: "second",
		Kind:          kind,
		Actor:         actor,
		Action:        action,
		Outcome:       outcome,
		RawText:       kind + " by " + actor,
		Entities:      ents,
	}
}

// TestC12BatchLifecycle covers BeginBatch/FinishBatch/GetBatch/ListBatches
// ListRunningBatches/FindDoneBatchBySHA including the fail-closed guards.
func TestC12BatchLifecycle(t *testing.T) {
	s := openRW(t)
	bid, err := s.BeginBatch("csv", "/synthetic/a.csv", "sha256:aaa", 10)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	if bid <= 0 {
		t.Fatalf("batch id = %d", bid)
	}
	// Running batch shows in the recovery queue, not as done.
	running, err := s.ListRunningBatches()
	if err != nil {
		t.Fatalf("list running: %v", err)
	}
	if len(running) != 1 || running[0].ID != bid || running[0].Status != BatchRunning {
		t.Fatalf("running = %+v", running)
	}
	if _, found, err := s.FindDoneBatchBySHA("sha256:aaa"); err != nil || found {
		t.Fatalf("running batch must not satisfy done-by-sha lookup: found=%v err=%v", found, err)
	}
	// Invalid finish inputs are rejected before any row changes.
	if err := s.FinishBatch(bid, "weird", `{}`); err == nil || !errors.Is(err, ErrInvalid) {
		t.Fatalf("FinishBatch weird status err = %v", err)
	}
	if err := s.FinishBatch(bid, BatchDone, "not json"); err == nil || !errors.Is(err, ErrInvalid) {
		t.Fatalf("FinishBatch bad stats err = %v", err)
	}
	if err := s.FinishBatch(bid+9999, BatchDone, `{}`); err == nil || !errors.Is(err, ErrNotFound) {
		t.Fatalf("FinishBatch unknown id err = %v", err)
	}
	// Happy path: done, finished_at set, stats stored verbatim.
	if err := s.FinishBatch(bid, BatchDone, `{"ingested":10}`); err != nil {
		t.Fatalf("finish: %v", err)
	}
	got, err := s.GetBatch(bid)
	if err != nil {
		t.Fatalf("get batch: %v", err)
	}
	if got.Status != BatchDone || got.FinishedAt == nil || got.StatsJSON != `{"ingested":10}` {
		t.Fatalf("batch = %+v", got)
	}
	if got.CaseID != nil {
		t.Fatalf("batch case_id should stay nil until association: %+v", got)
	}
	// Done-by-sha lookup now finds it; unknown sha does not.
	if _, found, err := s.FindDoneBatchBySHA("sha256:aaa"); err != nil || !found {
		t.Fatalf("FindDoneBatchBySHA = %v, %v", found, err)
	}
	if _, found, err := s.FindDoneBatchBySHA("sha256:zzz"); err != nil || found {
		t.Fatalf("unknown sha found = %v, err = %v", found, err)
	}
	if _, err := s.GetBatch(bid + 9999); err == nil || !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetBatch unknown err = %v", err)
	}
	// A second batch finished failed and quarantined: both leave the running
	// queue and are listed by ListBatches.
	b2, err := s.BeginBatch("syslog", "/synthetic/b.log", "sha256:bbb", 1)
	if err != nil {
		t.Fatalf("begin 2: %v", err)
	}
	if err := s.FinishBatch(b2, BatchFailed, `{"error":"synthetic"}`); err != nil {
		t.Fatalf("finish failed: %v", err)
	}
	b3, err := s.BeginBatch("json", "/synthetic/c.json", "sha256:ccc", 1)
	if err != nil {
		t.Fatalf("begin 3: %v", err)
	}
	if err := s.FinishBatch(b3, BatchQuarantined, `{"quarantined":1}`); err != nil {
		t.Fatalf("finish quarantined: %v", err)
	}
	if running, err := s.ListRunningBatches(); err != nil || len(running) != 0 {
		t.Fatalf("running after finishes = %+v, %v", running, err)
	}
	all, err := s.ListBatches()
	if err != nil {
		t.Fatalf("list batches: %v", err)
	}
	if len(all) != 3 {
		t.Fatalf("ListBatches = %d rows", len(all))
	}
}

// TestC12ImportRecordsAndCounters covers AddImportRecords, ListImportRecords
// (all + status filter + limit), CountImportRecords, CountEventsByBatch and
// ListEventsByBatch clamp semantics.
func TestC12ImportRecordsAndCounters(t *testing.T) {
	s, caseID, bid := c12seed(t)
	// Seeded batch: 3 ok records (one per event) + 1 quarantined.
	recs, err := s.ListImportRecords(bid, "", 0)
	if err != nil {
		t.Fatalf("list records: %v", err)
	}
	if len(recs) != 4 {
		t.Fatalf("records = %d", len(recs))
	}
	q, err := s.ListImportRecords(bid, RecordQuarantined, 0)
	if err != nil {
		t.Fatalf("list quarantined: %v", err)
	}
	if len(q) != 1 || q[0].Status != RecordQuarantined || q[0].Error == nil || *q[0].Error == "" {
		t.Fatalf("quarantined = %+v", q)
	}
	okOnly, err := s.ListImportRecords(bid, RecordOK, 0)
	if err != nil {
		t.Fatalf("list ok: %v", err)
	}
	if len(okOnly) != 3 {
		t.Fatalf("ok records = %d", len(okOnly))
	}
	limited, err := s.ListImportRecords(bid, "", 2)
	if err != nil {
		t.Fatalf("list limited: %v", err)
	}
	if len(limited) != 2 {
		t.Fatalf("limited = %d", len(limited))
	}
	counts, err := s.CountImportRecords(bid)
	if err != nil {
		t.Fatalf("count records: %v", err)
	}
	if counts[RecordOK] != 3 || counts[RecordQuarantined] != 1 {
		t.Fatalf("counts = %v", counts)
	}
	empty, err := s.CountImportRecords(bid + 9999)
	if err != nil {
		t.Fatalf("count unknown: %v", err)
	}
	if len(empty) != 0 {
		t.Fatalf("unknown batch counts = %v", empty)
	}
	// CountEventsByCase / CountEventsByBatch.
	n, err := s.CountEventsByCase(caseID)
	if err != nil {
		t.Fatalf("count by case: %v", err)
	}
	if n != 3 {
		t.Fatalf("case count = %d", n)
	}
	n, err = s.CountEventsByCase(caseID + 9999)
	if err != nil || n != 0 {
		t.Fatalf("unknown case count = %d, %v", n, err)
	}
	nb, err := s.CountEventsByBatch(bid)
	if err != nil || nb != 3 {
		t.Fatalf("batch count = %d, %v", nb, err)
	}
	// ListEventsByBatch clamps limit <= 0 to 1000 and honours positive limits.
	evs, err := s.ListEventsByBatch(bid, 0)
	if err != nil {
		t.Fatalf("events by batch: %v", err)
	}
	if len(evs) != 3 {
		t.Fatalf("events by batch = %d", len(evs))
	}
	evs, err = s.ListEventsByBatch(bid, 2)
	if err != nil || len(evs) != 2 {
		t.Fatalf("limited events by batch = %d, %v", len(evs), err)
	}
}

// TestC12LoadEventsDedupeAndTombstones covers the global content-hash dedupe
// (including tombstoned rows: re-import must not resurrect deleted events),
// empty-input no-ops, and the evidence-originals round trip.
func TestC12LoadEventsDedupeAndTombstones(t *testing.T) {
	s, caseID, bid := c12seed(t)
	// Re-import of the same content hashes: every event is skipped-dup and no
	// new rows appear.
	events := []Event{
		c12event("2026-01-01T00:00:00Z", "login", "alice", "auth", "ok",
			[]EntityRef{{Type: "account", Name: "alice", Role: "user"}}),
		c12event("2026-01-02T00:00:00Z", "write", "bob", "fs", "ok",
			[]EntityRef{{Type: "host", Name: "vm02", Role: "host"}}),
		c12event("2026-01-03T00:00:00Z", "login", "alice", "auth", "fail",
			[]EntityRef{{Type: "account", Name: "alice", Role: "user"}}),
	}
	res, err := s.LoadEvents(bid, "sha256:c12feed", events, nil)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if len(res) != 3 {
		t.Fatalf("reload results = %d", len(res))
	}
	for i, r := range res {
		if r.Status != RecordSkippedDup || r.EventID <= 0 {
			t.Fatalf("result %d = %+v", i, r)
		}
	}
	n, err := s.CountEventsByCase(caseID)
	if err != nil || n != 3 {
		t.Fatalf("count after re-import = %d, %v", n, err)
	}
	// Empty input is a no-op: no records appended.
	before, err := s.CountImportRecords(bid)
	if err != nil {
		t.Fatalf("counts: %v", err)
	}
	if _, err := s.LoadEvents(bid, "sha256:c12feed", nil, nil); err != nil {
		t.Fatalf("empty load: %v", err)
	}
	after, err := s.CountImportRecords(bid)
	if err != nil {
		t.Fatalf("counts: %v", err)
	}
	if before[RecordOK] != after[RecordOK] || before[RecordSkippedDup] != after[RecordSkippedDup] {
		t.Fatalf("empty load changed records: %v -> %v", before, after)
	}
	// Tombstone one event: reads hide it, but dedupe still counts it (a
	// re-import must NOT resurrect the deleted row).
	evs, err := s.ListEventsByCase(caseID, 0)
	if err != nil || len(evs) != 3 {
		t.Fatalf("events = %d, %v", len(evs), err)
	}
	target := evs[0].ID
	if err := s.TombstoneEvent(target); err != nil {
		t.Fatalf("tombstone: %v", err)
	}
	if _, err := s.GetEvent(target); err == nil || !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetEvent tombstoned err = %v", err)
	}
	if _, err := s.GetEvent(target + 999999); err == nil || !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetEvent missing err = %v", err)
	}
	res2, err := s.LoadEvents(bid, "sha256:c12feed",
		[]Event{events[0]}, nil)
	if err != nil {
		t.Fatalf("reload after tombstone: %v", err)
	}
	if len(res2) != 1 || res2[0].Status != RecordSkippedDup || res2[0].EventID != target {
		t.Fatalf("tombstoned re-import = %+v", res2)
	}
	n, err = s.CountEventsByCase(caseID)
	if err != nil || n != 2 {
		t.Fatalf("count after tombstone = %d, %v", n, err)
	}
	// Evidence originals round trip.
	if err := s.RecordEvidenceOriginal(bid, "/synthetic/evidence/orig1.log", 42, "sha256:orig", "orig1.log"); err != nil {
		t.Fatalf("record original: %v", err)
	}
	p, ok, err := s.OriginalPathForBatch(bid)
	if err != nil || !ok || p != "/synthetic/evidence/orig1.log" {
		t.Fatalf("original path = %q, %v, %v", p, ok, err)
	}
	p, ok, err = s.OriginalPathForBatch(bid + 9999)
	if err != nil || ok || p != "" {
		t.Fatalf("unknown batch original = %q, %v, %v", p, ok, err)
	}
}

// TestC12EntityReadPaths covers the entities.go read surface: per-case and
// global listings, link resolution through live events only, filter
// combinations and limit clamps, and entity counts.
func TestC12EntityReadPaths(t *testing.T) {
	s, caseID, bid := c12seed(t)
	// ListEventsByCase: ordered by occurred_at, id; limit clamps.
	evs, err := s.ListEventsByCase(caseID, 0)
	if err != nil {
		t.Fatalf("events by case: %v", err)
	}
	if len(evs) != 3 {
		t.Fatalf("events = %d", len(evs))
	}
	for i := 1; i < len(evs); i++ {
		if evs[i-1].OccurredAt > evs[i].OccurredAt {
			t.Fatalf("not chronological: %q then %q", evs[i-1].OccurredAt, evs[i].OccurredAt)
		}
	}
	if evs[0].CaseID == nil || *evs[0].CaseID != caseID {
		t.Fatalf("event case_id = %v", evs[0].CaseID)
	}
	limited, err := s.ListEventsByCase(caseID, 2)
	if err != nil || len(limited) != 2 {
		t.Fatalf("limited = %d, %v", len(limited), err)
	}
	other, err := s.ListEventsByCase(caseID+9999, 0)
	if err != nil || len(other) != 0 {
		t.Fatalf("unknown case events = %d, %v", len(other), err)
	}
	// Global and per-case entity listings.
	globalEnts, err := s.ListEntities(nil, 0)
	if err != nil {
		t.Fatalf("list entities: %v", err)
	}
	if len(globalEnts) != 2 {
		t.Fatalf("global entities = %+v", globalEnts)
	}
	byCase, err := s.ListEntities(&caseID, 0)
	if err != nil {
		t.Fatalf("list entities by case: %v", err)
	}
	if len(byCase) != 0 {
		t.Fatalf("entities table case filter should be empty until entities claim a case: %+v", byCase)
	}
	// Claim entities for the case via UpsertEntities with an explicit caseID,
	// using the nil-tx fallback path (s.db).
	evID := evs[0].ID
	refs := []EntityRef{{Type: "account", Name: "alice", Role: "user"}, {Type: "host", Name: "vm99", Role: "host"}}
	if err := s.UpsertEntities(nil, &caseID, evID, refs, "2026-01-01T00:00:00.000000000Z"); err != nil {
		t.Fatalf("upsert entities: %v", err)
	}
	claimed, err := s.ListEntities(&caseID, 0)
	if err != nil {
		t.Fatalf("claimed entities: %v", err)
	}
	if len(claimed) != 2 {
		t.Fatalf("claimed = %+v", claimed)
	}
	for _, e := range claimed {
		if e.CaseID == nil || *e.CaseID != caseID {
			t.Fatalf("entity case_id = %v", e.CaseID)
		}
	}
	// ListEntitiesForCase resolves through live event links, not the entities
	// own case_id column (C04 D-11): tombstoned events drop out.
	linked, err := s.ListEntitiesForCase(caseID, 0)
	if err != nil {
		t.Fatalf("entities for case: %v", err)
	}
	if len(linked) != 3 {
		t.Fatalf("linked = %+v", linked)
	}
	if err := s.TombstoneEvent(evs[0].ID); err != nil {
		t.Fatalf("tombstone: %v", err)
	}
	linked2, err := s.ListEntitiesForCase(caseID, 0)
	if err != nil {
		t.Fatalf("entities for case after tombstone: %v", err)
	}
	if len(linked2) != 2 || !c12hasName(linked2, "vm02") || !c12hasName(linked2, "alice") {
		t.Fatalf("linked after tombstone = %+v", linked2)
	}
	// ListEventEntities for a live event and a missing one.
	ee, err := s.ListEventEntities(evs[1].ID)
	if err != nil {
		t.Fatalf("event entities: %v", err)
	}
	if len(ee) != 1 || ee[0].Name != "vm02" || ee[0].Type != "host" {
		t.Fatalf("event entities = %+v", ee)
	}
	none, err := s.ListEventEntities(evs[1].ID + 999999)
	if err != nil || len(none) != 0 {
		t.Fatalf("missing event entities = %+v, %v", none, err)
	}
	// ListEvents filter combinations.
	f := EventFilter{CaseID: &caseID, Kind: "login", Limit: 10}
	logins, err := s.ListEvents(f)
	if err != nil {
		t.Fatalf("filter logins: %v", err)
	}
	if len(logins) != 1 || logins[0].Kind != "login" {
		t.Fatalf("logins = %+v", logins)
	}
	f = EventFilter{BatchID: bid, Limit: 10}
	fromBatch, err := s.ListEvents(f)
	if err != nil || len(fromBatch) != 2 { // evs[0] tombstoned above; ListEvents hides tombstoned rows
		t.Fatalf("batch filter = %d, %v", len(fromBatch), err)
	}
	f = EventFilter{Kind: "write", Limit: 10}
	fails, err := s.ListEvents(f)
	if err != nil || len(fails) != 1 {
		t.Fatalf("outcome filter = %d, %v", len(fails), err)
	}
	f = EventFilter{Limit: 0}
	if _, err := s.ListEvents(f); err != nil {
		t.Fatalf("default limit filter: %v", err)
	}
	// ListEntitiesWithCounts reflects live events only.
	counts, err := s.ListEntitiesWithCounts(0)
	if err != nil {
		t.Fatalf("counts: %v", err)
	}
	if len(counts) != 3 { // alice, vm02, vm99; vm99 has 0 live links after tombstone
		t.Fatalf("entity counts = %+v", counts)
	}
	var total int64
	for _, c := range counts {
		total += c.EventCount
	}
	if total != 2 {
		t.Fatalf("expected 2 live-event entity links after tombstone, got %d: %+v", total, counts)
	}
	_ = bid
}

// TestC12CorrelateReadPaths covers ReplaceCorrelations happy path plus every
// validateCorrelationRow rejection branch not already covered by
// correlate_test.go, and the CorrelationInput/ListFindings read paths.
func TestC12CorrelateReadPaths(t *testing.T) {
	s, caseID, _ := c12seed(t)
	// Valid high-confidence row derives one finding; recompute with empty rows
	// soft-deletes the derived findings.
	src := []correlate.SourceRef{{EventID: 1, OccurredAt: "2026-01-01T00:00:00Z", Actor: "alice", Action: "login", Outcome: "ok"}}
	alt := []string{"scheduled maintenance window", "shared service account"}
	rows := []correlate.Row{{
		SubjectA:     "account:alice",
		SubjectB:     "host:vm02",
		Metric:       correlate.MetricCooccurrence,
		Value:        8,
		Confidence:   "high",
		Sources:      src,
		Alternatives: alt,
	}}
	if err := s.ReplaceCorrelations(caseID, rows); err != nil {
		t.Fatalf("replace correlations: %v", err)
	}
	got, err := s.ListCorrelations(caseID)
	if err != nil {
		t.Fatalf("list correlations: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("correlations = %+v", got)
	}
	findings, err := s.ListFindings(caseID)
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	if len(findings) != 1 || findings[0].Confidence != "high" {
		t.Fatalf("findings = %+v", findings)
	}
	// Empty recompute soft-deletes derived findings but keeps audit history.
	if err := s.ReplaceCorrelations(caseID, nil); err != nil {
		t.Fatalf("empty replace: %v", err)
	}
	after, err := s.ListFindings(caseID)
	if err != nil {
		t.Fatalf("list findings after empty recompute: %v", err)
	}
	if len(after) != 0 {
		t.Fatalf("findings after empty recompute = %+v", after)
	}
	// Guard branches.
	if err := s.ReplaceCorrelations(caseID-9999, rows); err == nil {
		t.Fatalf("unknown case accepted")
	}
	if _, err := s.ListCorrelations(caseID - 9999); err == nil {
		t.Fatalf("ListCorrelations unknown case accepted")
	}
	if _, err := s.ListFindings(caseID - 9999); err == nil {
		t.Fatalf("ListFindings unknown case accepted")
	}
	if _, err := s.ListCorrelations(0); err == nil {
		t.Fatalf("ListCorrelations zero case accepted")
	}
	if _, err := s.ListFindings(0); err == nil {
		t.Fatalf("ListFindings zero case accepted")
	}
	// validateCorrelationRow rejection branches.
	bad := func(name string, mutate func(*correlate.Row)) {
		t.Helper()
		r := correlate.Row{
			SubjectA: "account:alice", SubjectB: "host:vm02", Metric: "shared_actor",
			Value: 8, Confidence: "high", Sources: src, Alternatives: alt,
		}
		mutate(&r)
		if err := s.ReplaceCorrelations(caseID, []correlate.Row{r}); err == nil {
			t.Fatalf("%s: accepted invalid row", name)
		}
	}
	bad("blank subject a", func(r *correlate.Row) { r.SubjectA = "  " })
	bad("blank subject b", func(r *correlate.Row) { r.SubjectB = "" })
	bad("unknown metric", func(r *correlate.Row) { r.Metric = "quantum_entanglement" })
	bad("NaN value", func(r *correlate.Row) { r.Value = math.NaN() })
	bad("negative value", func(r *correlate.Row) { r.Value = -1 })
	bad("invalid confidence", func(r *correlate.Row) { r.Confidence = "certain" })
	bad("confidence divergence", func(r *correlate.Row) { r.Confidence = "low" })
	bad("no sources", func(r *correlate.Row) { r.Sources = nil })
	bad("no alternatives", func(r *correlate.Row) { r.Alternatives = nil })
	bad("blank alternative", func(r *correlate.Row) { r.Alternatives = []string{"   "} })
	// CorrelationInput over the seeded case.
	in, err := s.CorrelationInput(caseID)
	if err != nil {
		t.Fatalf("correlation input: %v", err)
	}
	if len(in) == 0 {
		t.Fatalf("correlation input empty for seeded case")
	}
	if _, err := s.CorrelationInput(caseID - 9999); err == nil {
		t.Fatalf("CorrelationInput unknown case accepted")
	}
}

// TestC12AuditDetailAndClamps covers marshalDetail through AppendAudit and
// the clampLimit helper via its exported callers.
func TestC12AuditDetailAndClamps(t *testing.T) {
	s, _, _ := c12seed(t)
	if err := s.AppendAudit("c12.test", "target:1", nil); err != nil {
		t.Fatalf("append nil detail: %v", err)
	}
	if err := s.AppendAudit("c12.test", "target:1", map[string]any{"k": "v"}); err != nil {
		t.Fatalf("append map detail: %v", err)
	}
	if err := s.AppendAudit("c12.test", "target:1", `{"pre":"marshalled"}`); err != nil {
		t.Fatalf("append pre-marshalled string detail: %v", err)
	}
	if err := s.AppendAudit("c12.test", "target:1", "not json"); err == nil {
		t.Fatalf("append invalid JSON string detail accepted")
	}
	entries, err := s.ListAudit(0)
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	if len(entries) < 3 {
		t.Fatalf("audit entries = %d, want >= 3", len(entries))
	}
	var foundNil, foundMap, foundPre bool
	for _, e := range entries {
		if e.Action != "c12.test" {
			continue
		}
		switch e.DetailJSON {
		case "{}":
			foundNil = true
		default:
			if strings.Contains(e.DetailJSON, `"k"`) {
				foundMap = true
			}
			if strings.Contains(e.DetailJSON, "marshalled") {
				foundPre = true
			}
		}
	}
	if !foundNil || !foundMap || !foundPre {
		t.Fatalf("audit detail variants missing: nil=%v map=%v pre=%v", foundNil, foundMap, foundPre)
	}
	limited, err := s.ListAudit(1)
	if err != nil {
		t.Fatalf("list audit limited: %v", err)
	}
	if len(limited) != 1 {
		t.Fatalf("limited audit = %d, want 1", len(limited))
	}
	if got := clampLimit(0); got != 1000 {
		t.Fatalf("clampLimit(0) = %d", got)
	}
	if got := clampLimit(-5); got != 1000 {
		t.Fatalf("clampLimit(-5) = %d", got)
	}
	if got := clampLimit(7); got != 7 {
		t.Fatalf("clampLimit(7) = %d", got)
	}
	if got := clampLimit(20000); got != 10000 {
		t.Fatalf("clampLimit(20000) = %d", got)
	}
}

// TestC12CrossCaseReads covers cross-case aggregation reads and the
// import-record/count helpers over the seeded batch.
func TestC12CrossCaseReads(t *testing.T) {
	s, caseID, bid := c12seed(t)
	other, err := s.CreateCase("C12 Second Case", "fixture")
	if err != nil {
		t.Fatalf("create second case: %v", err)
	}
	src := []correlate.SourceRef{{EventID: 1, OccurredAt: "2026-01-01T00:00:00Z", Actor: "alice", Action: "login", Outcome: "ok"}}
	alt := []string{"scheduled maintenance"}
	rows := []correlate.Row{{
		SubjectA: "account:alice", SubjectB: "host:vm02", Metric: correlate.MetricCooccurrence,
		Value: 8, Confidence: "high", Sources: src, Alternatives: alt,
	}}
	if err := s.ReplaceCorrelations(caseID, rows); err != nil {
		t.Fatalf("replace correlations case 1: %v", err)
	}
	if err := s.ReplaceCorrelations(other.ID, rows); err != nil {
		t.Fatalf("replace correlations case 2: %v", err)
	}
	all, err := s.ListAllFindings(0)
	if err != nil {
		t.Fatalf("list all findings: %v", err)
	}
	if len(all) < 2 {
		t.Fatalf("all findings = %d, want >= 2 across cases", len(all))
	}
	one, err := s.ListAllFindings(1)
	if err != nil {
		t.Fatalf("list all findings limited: %v", err)
	}
	if len(one) != 1 {
		t.Fatalf("limited all findings = %d, want 1", len(one))
	}
	if _, err := s.CreateNote(caseID, "analyst", "note one"); err != nil {
		t.Fatalf("create note 1: %v", err)
	}
	if _, err := s.CreateNote(other.ID, "analyst", "note two"); err != nil {
		t.Fatalf("create note 2: %v", err)
	}
	notes, err := s.ListAllNotes(0)
	if err != nil {
		t.Fatalf("list all notes: %v", err)
	}
	if len(notes) < 2 {
		t.Fatalf("all notes = %d, want >= 2", len(notes))
	}
	n, err := s.CountEventsByCase(caseID)
	if err != nil {
		t.Fatalf("count events by case: %v", err)
	}
	if n != 3 {
		t.Fatalf("count events by case = %d, want 3", n)
	}
	n, err = s.CountEventsByCase(other.ID)
	if err != nil {
		t.Fatalf("count events second case: %v", err)
	}
	if n != 0 {
		t.Fatalf("count events second case = %d, want 0", n)
	}
	records, err := s.ListImportRecords(bid, "", 0)
	if err != nil {
		t.Fatalf("list import records: %v", err)
	}
	if len(records) != 4 {
		t.Fatalf("import records = %d, want 4 (3 ok + 1 quarantined)", len(records))
	}
	okRecords, err := s.ListImportRecords(bid, RecordOK, 0)
	if err != nil {
		t.Fatalf("list ok records: %v", err)
	}
	if len(okRecords) != 3 {
		t.Fatalf("ok records = %d, want 3", len(okRecords))
	}
	qRecords, err := s.ListImportRecords(bid, RecordQuarantined, 0)
	if err != nil {
		t.Fatalf("list quarantined records: %v", err)
	}
	if len(qRecords) != 1 {
		t.Fatalf("quarantined records = %d, want 1", len(qRecords))
	}
	counts, err := s.CountImportRecords(bid)
	if err != nil {
		t.Fatalf("count import records: %v", err)
	}
	if counts[RecordOK] != 3 || counts[RecordQuarantined] != 1 {
		t.Fatalf("record counts = %v", counts)
	}
	nBatch, err := s.CountEventsByBatch(bid)
	if err != nil {
		t.Fatalf("count events by batch: %v", err)
	}
	if nBatch != 3 {
		t.Fatalf("count events by batch = %d, want 3", nBatch)
	}
	rowsBatch, err := s.ListEventsByBatch(bid, 2)
	if err != nil {
		t.Fatalf("list events by batch: %v", err)
	}
	if len(rowsBatch) != 2 {
		t.Fatalf("events by batch limited = %d, want 2", len(rowsBatch))
	}
	rowsAll, err := s.ListEventsByBatch(bid, 0)
	if err != nil {
		t.Fatalf("list events by batch unlimited: %v", err)
	}
	if len(rowsAll) != 3 {
		t.Fatalf("events by batch unlimited = %d, want 3", len(rowsAll))
	}
}

// TestC12CaseReadPaths covers case validation, tombstone visibility and
// not-found semantics for the case read API.
func TestC12CaseReadPaths(t *testing.T) {
	s, _, _ := c12seed(t)
	if _, err := s.CreateCase("   ", ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("blank title err = %v, want ErrInvalid", err)
	}
	c, err := s.CreateCase("  C12 Trim Me  ", "summary")
	if err != nil {
		t.Fatalf("create case: %v", err)
	}
	if c.Title != "C12 Trim Me" {
		t.Fatalf("title = %q, want trimmed", c.Title)
	}
	if c.Status != StatusOpen || c.ClosedAt != nil {
		t.Fatalf("new case status = %q closedAt = %v", c.Status, c.ClosedAt)
	}
	if _, err := s.GetCase(999999, false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get missing case err = %v, want ErrNotFound", err)
	}
	if _, err := s.GetCase(999999, true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get missing case (incl deleted) err = %v", err)
	}
	if err := s.DeleteCase(999999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete missing case err = %v, want ErrNotFound", err)
	}
	if err := s.DeleteCase(c.ID); err != nil {
		t.Fatalf("delete case: %v", err)
	}
	if _, err := s.GetCase(c.ID, false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get tombstoned case err = %v, want ErrNotFound", err)
	}
	got, err := s.GetCase(c.ID, true)
	if err != nil {
		t.Fatalf("get tombstoned case: %v", err)
	}
	if got.DeletedAt == nil {
		t.Fatalf("tombstoned case DeletedAt = nil")
	}
	live, err := s.ListCases(false)
	if err != nil {
		t.Fatalf("list cases: %v", err)
	}
	for _, cc := range live {
		if cc.ID == c.ID {
			t.Fatalf("ListCases(false) returned tombstoned case %d", c.ID)
		}
	}
	allCases, err := s.ListCases(true)
	if err != nil {
		t.Fatalf("list cases incl deleted: %v", err)
	}
	var seen bool
	for _, cc := range allCases {
		if cc.ID == c.ID {
			seen = true
		}
	}
	if !seen {
		t.Fatalf("ListCases(true) missing tombstoned case %d", c.ID)
	}
}

// TestC12TimeRangeAndSearch covers AssociateTimeRangeToCase validation and
// the timeline search/group read paths over seeded + synthetic events.
func TestC12TimeRangeAndSearch(t *testing.T) {
	s, caseID, _ := c12seed(t)
	rangeCase, err := s.CreateCase("C12 Range Case", "")
	if err != nil {
		t.Fatalf("create range case: %v", err)
	}
	bid2, err := s.BeginBatch("jsonl", "/synthetic/c12-range.jsonl", "sha256:c12range", 2)
	if err != nil {
		t.Fatalf("begin range batch: %v", err)
	}
	events := []Event{
		c12event("2026-02-01T00:00:00Z", "login", "carol", "auth", "ok", nil),
		c12event("2026-02-15T12:00:00Z", "write", "carol", "fs", "ok", nil),
	}
	if _, err := s.LoadEvents(bid2, "sha256:c12range", events, nil); err != nil {
		t.Fatalf("load range events: %v", err)
	}
	if _, err := s.AssociateTimeRangeToCase(rangeCase.ID, "not-a-time", "2026-02-28T00:00:00Z"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad from err = %v, want ErrInvalid", err)
	}
	if _, err := s.AssociateTimeRangeToCase(rangeCase.ID, "2026-02-01T00:00:00Z", "also-bad"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad to err = %v, want ErrInvalid", err)
	}
	n, err := s.AssociateTimeRangeToCase(rangeCase.ID, "2026-02-01T00:00:00Z", "2026-02-28T00:00:00Z")
	if err != nil {
		t.Fatalf("associate range: %v", err)
	}
	if n != 2 {
		t.Fatalf("range updated = %d, want 2", n)
	}
	n, err = s.AssociateTimeRangeToCase(rangeCase.ID, "2026-02-01T00:00:00Z", "2026-02-28T00:00:00Z")
	if err != nil {
		t.Fatalf("re-associate range: %v", err)
	}
	if n != 0 {
		t.Fatalf("re-associate updated = %d, want 0 (already linked)", n)
	}
	rows, err := s.ListEventsByBatch(bid2, 0)
	if err != nil {
		t.Fatalf("list range batch events: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("range batch events = %d, want 2", len(rows))
	}
	if err := s.TombstoneEvent(rows[0].ID); err != nil {
		t.Fatalf("tombstone: %v", err)
	}
	cnt, err := s.CountEventsByCase(rangeCase.ID)
	if err != nil {
		t.Fatalf("count range case: %v", err)
	}
	if cnt != 1 {
		t.Fatalf("range case live count = %d, want 1 after tombstone", cnt)
	}
	if err := s.RebuildFTS(); err != nil {
		t.Fatalf("rebuild fts: %v", err)
	}
	found, _, err := s.SearchEvents(TimelineFilter{Q: "alice", Limit: 10})
	if err != nil {
		t.Fatalf("search alice: %v", err)
	}
	if len(found) != 2 {
		t.Fatalf("search alice = %d rows, want 2", len(found))
	}
	found, _, err = s.SearchEvents(TimelineFilter{Q: "alice-no-such-token", Limit: 10})
	if err != nil {
		t.Fatalf("search miss: %v", err)
	}
	if len(found) != 0 {
		t.Fatalf("search miss = %d rows, want 0", len(found))
	}
	found, _, err = s.SearchEvents(TimelineFilter{CaseID: &caseID, Kind: "write", Limit: 10})
	if err != nil {
		t.Fatalf("search kind filter: %v", err)
	}
	if len(found) != 1 {
		t.Fatalf("kind filter = %d rows, want 1", len(found))
	}
	found, _, err = s.SearchEvents(TimelineFilter{From: "2026-01-02T00:00:00Z", To: "2026-01-03T00:00:00Z", Limit: 10})
	if err != nil {
		t.Fatalf("search range filter: %v", err)
	}
	if len(found) != 1 {
		t.Fatalf("range filter = %d rows, want 1 (half-open end)", len(found))
	}
	if _, _, err := s.SearchEvents(TimelineFilter{From: "garbage", Limit: 10}); err == nil {
		t.Fatalf("search with bad From accepted")
	}
	groups, err := s.GroupTimeline(TimelineFilter{CaseID: &caseID}, "kind")
	if err != nil {
		t.Fatalf("group by kind: %v", err)
	}
	var loginCount, writeCount int64
	for _, g := range groups {
		switch g.Key {
		case "login":
			loginCount = g.Count
		case "write":
			writeCount = g.Count
		}
	}
	if loginCount != 2 || writeCount != 1 {
		t.Fatalf("groups login=%d write=%d, want 2/1", loginCount, writeCount)
	}
	if _, err := s.GroupTimeline(TimelineFilter{CaseID: &caseID}, "bogus"); err == nil {
		t.Fatalf("group by bogus accepted")
	}
}

func c12hasName(ents []Entity, name string) bool {
	for _, e := range ents {
		if e.Name == name {
			return true
		}
	}
	return false
}
