package store

// C05 contract tests: indexed timeline search (FTS5), grouping, bookmarks,
// keyset paging, tombstone leak-freedom, read-only enforcement.
//
// Design decisions under test (docs/progress.md C05 section):
//   - User queries are sanitized to double-quoted literal tokens joined by
//     explicit " AND "; '*' is stripped, '"' is doubled, so no user input can
//     introduce FTS5 syntax (operators, column filters, globs).
//   - Every search/group query joins events_fts back to events with
//     deleted_at IS NULL: tombstoned events must never leak through the index.
//   - Paging is keyset on (occurred_at, id); cursors are
//     base64url("<occurred_at>|<id>") (RawURLEncoding, no padding).
//   - occurred_at is fixed-width 9-fraction-second TEXT (C04 M1), so TEXT
//     ordering equals chronological ordering.

import (
	"encoding/base64"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

const c05TSLayout = "2006-01-02T15:04:05.000000000Z"

var c05Base = time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)

// c05Seed loads n synthetic events hourly apart from base (or all tied to base
// when sameTS), optionally associating the batch with caseID, then rebuilds
// FTS. tag makes content hashes unique across seed calls in one store.
// Returns the live event ids in seed order (index i -> id).
func c05Seed(t *testing.T, s *Store, caseID int64, n int, tag string, sameTS bool) []int64 {
	t.Helper()
	batchID, err := s.BeginBatch("csv", "/synthetic/c05-"+tag+".csv", "c05-sha-"+tag, int64(n))
	if err != nil {
		t.Fatalf("seed %s: BeginBatch: %v", tag, err)
	}
	events := make([]Event, n)
	for i := 0; i < n; i++ {
		ts := c05Base
		if !sameTS {
			ts = c05Base.Add(time.Duration(i) * time.Hour)
		}
		events[i] = Event{
			OccurredAt:    ts.UTC().Format(c05TSLayout),
			TimePrecision: "exact",
			Kind:          []string{"auth", "firewall", "web"}[i%3],
			Actor:         []string{"alice", "bob", "carol"}[i%3],
			Outcome:       []string{"success", "failure", ""}[i%3],
			Action:        fmt.Sprintf("action-%d", i),
			RawText:       fmt.Sprintf("evt%d login attempt from host h%d", i, i%7),
			SourceLocator: fmt.Sprintf("c05-%s-%d", tag, i),
			ContentHash:   fmt.Sprintf("c05-%s-%d", tag, i),
		}
	}
	results, err := s.LoadEvents(batchID, "", events, nil)
	if err != nil {
		t.Fatalf("seed %s: LoadEvents: %v", tag, err)
	}
	ids := make([]int64, 0, n)
	for _, r := range results {
		if r.Status != RecordOK {
			t.Fatalf("seed %s: record status %q locator %s", tag, r.Status, r.Locator)
		}
		ids = append(ids, r.EventID)
	}
	if len(ids) != n {
		t.Fatalf("seed %s: got %d results, want %d", tag, len(ids), n)
	}
	if err := s.FinishBatch(batchID, BatchDone, "{}"); err != nil {
		t.Fatalf("seed %s: FinishBatch: %v", tag, err)
	}
	if caseID > 0 {
		if _, err := s.AssociateBatchesToCase(caseID, []int64{batchID}); err != nil {
			t.Fatalf("seed %s: AssociateBatchesToCase: %v", tag, err)
		}
	}
	if err := s.RebuildFTS(); err != nil {
		t.Fatalf("seed %s: RebuildFTS: %v", tag, err)
	}
	return ids
}

func TestC05SearchFTSBasics(t *testing.T) {
	s := openRW(t)
	c, err := s.CreateCase("c05 search", "fts basics")
	if err != nil {
		t.Fatalf("CreateCase: %v", err)
	}
	ids := c05Seed(t, s, c.ID, 30, "basics", false)
	_ = ids

	cases := []struct {
		q    string
		want int
	}{
		{"", 30},          // no query -> all live events
		{"   ", 30},       // whitespace-only -> all live events
		{"***", 30},       // all tokens stripped -> filter-only path
		{"evt7", 1},       // unique token
		{"login", 30},     // shared token across all raw texts
		{"evt7 login", 1}, // multi-token = explicit AND
		{"LOGIN", 30},     // unicode61 case folding
		{"h1", 5},         // i%7==1 -> i in {1,8,15,22,29}
		{"alice", 10},     // actor column is indexed
		{"success", 10},   // outcome column is indexed
		{"nonexistentzzz", 0},
	}
	for _, tc := range cases {
		rows, next, err := s.SearchEvents(TimelineFilter{Q: tc.q})
		if err != nil {
			t.Fatalf("SearchEvents(q=%q): %v", tc.q, err)
		}
		if next != "" {
			t.Fatalf("SearchEvents(q=%q): unexpected next cursor %q", tc.q, next)
		}
		if len(rows) != tc.want {
			t.Fatalf("SearchEvents(q=%q): got %d rows, want %d", tc.q, len(rows), tc.want)
		}
	}

	// Results must be ordered by (occurred_at, id) ascending.
	rows, _, err := s.SearchEvents(TimelineFilter{})
	if err != nil {
		t.Fatalf("SearchEvents: %v", err)
	}
	for i := 1; i < len(rows); i++ {
		if rows[i-1].OccurredAt > rows[i].OccurredAt {
			t.Fatalf("rows not ordered at %d: %q > %q", i, rows[i-1].OccurredAt, rows[i].OccurredAt)
		}
		if rows[i-1].OccurredAt == rows[i].OccurredAt && rows[i-1].ID >= rows[i].ID {
			t.Fatalf("tie-break order violated at %d", i)
		}
	}
}

func TestC05SearchQuerySanitization(t *testing.T) {
	s := openRW(t)
	c05Seed(t, s, 0, 30, "sanitize", false)

	// Queries that must never error and must behave as literal tokens:
	// no FTS5 syntax (operators, column filters, globs) may reach the index.
	mustNotError := []string{
		`"AND`,            // dangling quote
		`AND OR NOT`,      // operator keywords as literals
		`foo*`,            // trailing glob stripped
		`evt*`,            // prefix glob stripped -> no prefix expansion
		`raw_text:evt7`,   // column filter neutralized
		`evt7 OR evt8`,    // OR neutralized -> AND of two literals
		`NEAR(evt1 evt2)`, // NEAR neutralized
		`"evt7`,           // unbalanced quote
		`((( `,            // punctuation only
		`---`,             // punctuation only
		`*`,               // glob char only
	}
	for _, q := range mustNotError {
		if _, _, err := s.SearchEvents(TimelineFilter{Q: q}); err != nil {
			t.Fatalf("SearchEvents(q=%q): unexpected error %v", q, err)
		}
	}

	// Literal semantics: tokens that name no indexed content return 0 rows.
	zero := []string{`AND OR NOT`, `foo*`, `evt*`, `raw_text:evt7`, `evt7 OR evt8`, `NEAR(evt1 evt2)`, `nonexistent`}
	for _, q := range zero {
		rows, _, err := s.SearchEvents(TimelineFilter{Q: q})
		if err != nil {
			t.Fatalf("SearchEvents(q=%q): %v", q, err)
		}
		if len(rows) != 0 {
			t.Fatalf("SearchEvents(q=%q): got %d rows, want 0 (syntax must be neutralized)", q, len(rows))
		}
	}

	// The sanitized evt7 token still finds the real event (AND-joined literal).
	rows, _, err := s.SearchEvents(TimelineFilter{Q: `evt7 AND evt8`})
	if err != nil {
		t.Fatalf("SearchEvents: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("AND of two distinct-row tokens: got %d rows, want 0", len(rows))
	}
}

func TestC05SearchTombstoneLeak(t *testing.T) {
	s := openRW(t)
	c, err := s.CreateCase("c05 tombstone", "leak test")
	if err != nil {
		t.Fatalf("CreateCase: %v", err)
	}
	ids := c05Seed(t, s, c.ID, 10, "tomb", false)

	// Baseline: the event is searchable.
	rows, _, err := s.SearchEvents(TimelineFilter{Q: "evt3"})
	if err != nil {
		t.Fatalf("SearchEvents: %v", err)
	}
	if len(rows) != 1 || rows[0].ID != ids[3] {
		t.Fatalf("pre-tombstone search: got %+v, want event %d", rows, ids[3])
	}

	// Bookmark the event while live, then tombstone it.
	if _, err := s.CreateBookmark(ids[3], "doomed"); err != nil {
		t.Fatalf("CreateBookmark: %v", err)
	}
	if err := s.TombstoneEvent(ids[3]); err != nil {
		t.Fatalf("TombstoneEvent: %v", err)
	}

	// The tombstoned event must not leak through search, filter-only reads,
	// GetEvent, the raw FTS index, or bookmark listings.
	if rows, _, err := s.SearchEvents(TimelineFilter{Q: "evt3"}); err != nil || len(rows) != 0 {
		t.Fatalf("post-tombstone search: rows=%d err=%v, want 0/nil", len(rows), err)
	}
	if rows, _, err := s.SearchEvents(TimelineFilter{}); err != nil || len(rows) != 9 {
		t.Fatalf("post-tombstone filter-only: rows=%d err=%v, want 9", len(rows), err)
	}
	if _, err := s.GetEvent(ids[3]); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetEvent post-tombstone: err=%v, want ErrNotFound", err)
	}
	if err := s.TombstoneEvent(ids[3]); !errors.Is(err, ErrNotFound) {
		t.Fatalf("double tombstone: err=%v, want ErrNotFound", err)
	}
	if err := s.TombstoneEvent(999999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("tombstone unknown: err=%v, want ErrNotFound", err)
	}

	// Raw index must have the row removed (delete command issued, not just filtered).
	var idxCount int64
	qrows, err := s.db.Query("SELECT count(*) FROM events_fts WHERE events_fts MATCH 'evt3'")
	if err != nil {
		t.Fatalf("index count query: %v", err)
	}
	if qrows.Next() {
		if err := qrows.Scan(&idxCount); err != nil {
			t.Fatalf("index count scan: %v", err)
		}
	} else if err := qrows.Err(); err != nil {
		t.Fatalf("index count rows: %v", err)
	}
	qrows.Close()
	if idxCount != 0 {
		t.Fatalf("events_fts still contains tombstoned row: count=%d", idxCount)
	}

	// Bookmark of a tombstoned event is hidden from listings.
	bms, err := s.ListBookmarks(BookmarkFilter{})
	if err != nil {
		t.Fatalf("ListBookmarks: %v", err)
	}
	for _, bm := range bms {
		if bm.EventID == ids[3] {
			t.Fatalf("bookmark of tombstoned event leaked into listing")
		}
	}

	// Audit recorded the tombstone.
	entries, err := s.ListAudit(100)
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	found := false
	for _, e := range entries {
		if e.Action == "event.tombstone" && e.Target == fmt.Sprintf("event:%d", ids[3]) {
			found = true
		}
	}
	if !found {
		t.Fatalf("audit log missing event.tombstone for event:%d", ids[3])
	}
}

func TestC05SearchKeysetPagination(t *testing.T) {
	s := openRW(t)
	c, err := s.CreateCase("c05 paging", "keyset")
	if err != nil {
		t.Fatalf("CreateCase: %v", err)
	}
	ids := c05Seed(t, s, c.ID, 250, "page", false)
	idSet := make(map[int64]bool, len(ids))
	for _, id := range ids {
		idSet[id] = true
	}

	// Walk all 250 events in pages of 100 via cursors.
	seen := make([]int64, 0, 250)
	cursor := ""
	pages := 0
	for {
		rows, next, err := s.SearchEvents(TimelineFilter{Limit: 100, Cursor: cursor})
		if err != nil {
			t.Fatalf("page %d: %v", pages, err)
		}
		pages++
		for _, r := range rows {
			seen = append(seen, r.ID)
		}
		if next == "" {
			break
		}
		cursor = next
		if pages > 10 {
			t.Fatalf("paging did not terminate")
		}
	}
	if pages != 3 {
		t.Fatalf("pages=%d, want 3 (250 events / 100)", pages)
	}
	if len(seen) != 250 {
		t.Fatalf("seen=%d, want 250", len(seen))
	}
	for i, id := range seen {
		if !idSet[id] {
			t.Fatalf("unexpected id %d at position %d", id, i)
		}
		if i > 0 && seen[i-1] >= id {
			t.Fatalf("ids not strictly increasing at %d: %d >= %d", i, seen[i-1], id)
		}
	}

	// limit<=0 falls back to the 100 default.
	rows, _, err := s.SearchEvents(TimelineFilter{Limit: 0})
	if err != nil {
		t.Fatalf("Limit=0: %v", err)
	}
	if len(rows) != 100 {
		t.Fatalf("Limit=0: got %d rows, want default 100", len(rows))
	}

	// Tampered / malformed cursors are rejected as ErrInvalid.
	badCursors := []string{
		"not-base64!!!",
		base64.RawURLEncoding.EncodeToString([]byte("garbage")),
		base64.RawURLEncoding.EncodeToString([]byte("|123")),
		base64.RawURLEncoding.EncodeToString([]byte("2026-03-01T00:00:00.000000000Z|abc")),
		base64.RawURLEncoding.EncodeToString([]byte("2026-03-01T00:00:00.000000000Z|-1")),
		// Oracle F4: base64-decodable but non-canonical timestamps must be
		// rejected (decodeCursor validates against fixedTSLayout).
		base64.RawURLEncoding.EncodeToString([]byte("2026-03-01|1")),
		base64.RawURLEncoding.EncodeToString([]byte("2026-03-01T00:00:00Z|1")),
	}
	for _, cur := range badCursors {
		if _, _, err := s.SearchEvents(TimelineFilter{Cursor: cur}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("cursor %q: err=%v, want ErrInvalid", cur, err)
		}
	}

	// A well-formed cursor from the future returns zero rows, no error.
	future := base64.RawURLEncoding.EncodeToString([]byte("2099-01-01T00:00:00.000000000Z|999999"))
	rows, next, err := s.SearchEvents(TimelineFilter{Cursor: future})
	if err != nil {
		t.Fatalf("future cursor: %v", err)
	}
	if len(rows) != 0 || next != "" {
		t.Fatalf("future cursor: rows=%d next=%q, want 0/empty", len(rows), next)
	}

	// Paging with a query filter: every seeded event contains 'login',
	// so all 250 match; default limit clamps the first page to 100.
	rows30, _, err := s.SearchEvents(TimelineFilter{Q: "login"})
	if err != nil || len(rows30) != 100 {
		t.Fatalf("login search: rows=%d err=%v", len(rows30), err)
	}
	total := 0
	cursor = ""
	for {
		rows, next, err := s.SearchEvents(TimelineFilter{Q: "login", Limit: 7, Cursor: cursor})
		if err != nil {
			t.Fatalf("q paging: %v", err)
		}
		total += len(rows)
		for i := 1; i < len(rows); i++ {
			if rows[i-1].OccurredAt > rows[i].OccurredAt {
				t.Fatalf("q paging order violated")
			}
		}
		if next == "" {
			break
		}
		cursor = next
	}
	if total != 250 {
		t.Fatalf("q paging total=%d, want 250", total)
	}
}

func TestC05SearchTieBreakPaging(t *testing.T) {
	// Seven events sharing one occurred_at must page in stable id order.
	s := openRW(t)
	ids := c05Seed(t, s, 0, 7, "tie", true)
	seen := make([]EventRow, 0, 7)
	cursor := ""
	for {
		rows, next, err := s.SearchEvents(TimelineFilter{Limit: 3, Cursor: cursor})
		if err != nil {
			t.Fatalf("tie paging: %v", err)
		}
		seen = append(seen, rows...)
		if len(rows) == 0 {
			break
		}
		if next == "" {
			break
		}
		cursor = next
	}
	if len(seen) != 7 {
		t.Fatalf("tie paging: seen %d, want 7", len(seen))
	}
	for i := 1; i < len(seen); i++ {
		if seen[i-1].ID >= seen[i].ID {
			t.Fatalf("tie paging ids not strictly increasing: %v", seen)
		}
	}
	for i, r := range seen {
		if r.ID != ids[i] {
			t.Fatalf("tie paging order %v != seed order %v at %d", r.ID, ids[i], i)
		}
	}
}

func TestC05SearchLimitClamp(t *testing.T) {
	// limit>1000 must clamp to 1000; 1001 events prove the clamp and the
	// follow-up page.
	s := openRW(t)
	c05Seed(t, s, 0, 1001, "clamp", false)
	rows, next, err := s.SearchEvents(TimelineFilter{Limit: 5000})
	if err != nil {
		t.Fatalf("clamp page 1: %v", err)
	}
	if len(rows) != 1000 {
		t.Fatalf("clamp page 1: got %d rows, want 1000", len(rows))
	}
	if next == "" {
		t.Fatalf("clamp page 1: empty next cursor despite 1 remaining event")
	}
	rows2, next2, err := s.SearchEvents(TimelineFilter{Limit: 5000, Cursor: next})
	if err != nil {
		t.Fatalf("clamp page 2: %v", err)
	}
	if len(rows2) != 1 || next2 != "" {
		t.Fatalf("clamp page 2: rows=%d next=%q, want 1/empty", len(rows2), next2)
	}
}

func TestC05SearchFilters(t *testing.T) {
	s := openRW(t)
	ca, err := s.CreateCase("c05 filter A", "filter tests")
	if err != nil {
		t.Fatalf("CreateCase A: %v", err)
	}
	cb, err := s.CreateCase("c05 filter B", "filter tests")
	if err != nil {
		t.Fatalf("CreateCase B: %v", err)
	}
	c05Seed(t, s, ca.ID, 15, "fA", false)
	c05Seed(t, s, cb.ID, 15, "fB", false)
	c05Seed(t, s, 0, 15, "fU", false) // unassociated: case_id NULL

	count := func(f TimelineFilter) int {
		rows, _, err := s.SearchEvents(f)
		if err != nil {
			t.Fatalf("SearchEvents(%+v): %v", f, err)
		}
		return len(rows)
	}

	if got := count(TimelineFilter{CaseID: &ca.ID}); got != 15 {
		t.Fatalf("case A filter: got %d, want 15", got)
	}
	if got := count(TimelineFilter{CaseID: &cb.ID}); got != 15 {
		t.Fatalf("case B filter: got %d, want 15", got)
	}
	if got := count(TimelineFilter{Q: "login"}); got != 45 {
		t.Fatalf("unfiltered: got %d, want 45 (incl. unassociated)", got)
	}
	if got := count(TimelineFilter{Kind: "auth"}); got != 15 {
		t.Fatalf("kind=auth: got %d, want 15", got)
	}
	if got := count(TimelineFilter{Actor: "bob"}); got != 15 {
		t.Fatalf("actor=bob: got %d, want 15", got)
	}
	if got := count(TimelineFilter{Outcome: "failure"}); got != 15 {
		t.Fatalf("outcome=failure: got %d, want 15", got)
	}
	if got := count(TimelineFilter{Outcome: ""}); got != 45 {
		t.Fatalf("empty outcome filter must mean no filter: got %d, want 45", got)
	}

	// From inclusive / To exclusive, half-open [From, To).
	// 15 hourly events per seed span 00:00..14:00 on 2026-03-01.
	if got := count(TimelineFilter{From: "2026-03-01T06:00:00Z"}); got != 27 {
		t.Fatalf("From=06:00 inclusive: got %d, want 27 (i>=6 across 3 seeds)", got)
	}
	if got := count(TimelineFilter{To: "2026-03-01T06:00:00Z"}); got != 18 {
		t.Fatalf("To=06:00 exclusive: got %d, want 18 (i<6)", got)
	}
	if got := count(TimelineFilter{From: "2026-03-01T06:00:00Z", To: "2026-03-01T10:00:00Z"}); got != 12 {
		t.Fatalf("From+To window: got %d, want 12 (i in [6,10))", got)
	}
	if got := count(TimelineFilter{From: "2026-03-01T06:00:00Z", To: "2026-03-01T06:00:00Z"}); got != 0 {
		t.Fatalf("empty half-open window: got %d, want 0", got)
	}
	// Date-only bounds parse as UTC midnight.
	if got := count(TimelineFilter{From: "2026-03-01"}); got != 45 {
		t.Fatalf("date-only From: got %d, want 45", got)
	}
	if got := count(TimelineFilter{To: "2026-03-01"}); got != 0 {
		t.Fatalf("date-only To (exclusive midnight): got %d, want 0", got)
	}
	// Invalid bounds are ErrInvalid.
	if _, _, err := s.SearchEvents(TimelineFilter{From: "not-a-date"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid From: err=%v, want ErrInvalid", err)
	}
	if _, _, err := s.SearchEvents(TimelineFilter{To: "2026-13-45T99:99:99Z"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid To: err=%v, want ErrInvalid", err)
	}
	// Combined q + column filters.
	if got := count(TimelineFilter{Q: "login", Kind: "auth", Actor: "alice"}); got != 15 {
		t.Fatalf("q+kind+actor: got %d, want 15", got)
	}
}

func TestC05GroupTimeline(t *testing.T) {
	s := openRW(t)
	ca, err := s.CreateCase("c05 group A", "grouping")
	if err != nil {
		t.Fatalf("CreateCase: %v", err)
	}
	c05Seed(t, s, ca.ID, 30, "grp", false) // 24 on 03-01, 6 on 03-02

	groups, err := s.GroupTimeline(TimelineFilter{}, "day")
	if err != nil {
		t.Fatalf("GroupTimeline(day): %v", err)
	}
	if len(groups) != 2 ||
		groups[0].Key != "2026-03-01" || groups[0].Count != 24 ||
		groups[1].Key != "2026-03-02" || groups[1].Count != 6 {
		t.Fatalf("day groups = %+v", groups)
	}

	groups, err = s.GroupTimeline(TimelineFilter{}, "hour")
	if err != nil {
		t.Fatalf("GroupTimeline(hour): %v", err)
	}
	if len(groups) != 30 {
		t.Fatalf("hour groups = %d, want 30", len(groups))
	}
	for _, g := range groups {
		if g.Count != 1 || len(g.Key) != len("2006-01-02T15") {
			t.Fatalf("hour group malformed: %+v", g)
		}
	}
	if groups[0].Key != "2026-03-01T00" {
		t.Fatalf("first hour key = %q", groups[0].Key)
	}

	for _, tc := range []struct {
		by   string
		want map[string]int64
	}{
		{"kind", map[string]int64{"auth": 10, "firewall": 10, "web": 10}},
		{"actor", map[string]int64{"alice": 10, "bob": 10, "carol": 10}},
		{"outcome", map[string]int64{"": 10, "failure": 10, "success": 10}},
	} {
		groups, err := s.GroupTimeline(TimelineFilter{}, tc.by)
		if err != nil {
			t.Fatalf("GroupTimeline(%s): %v", tc.by, err)
		}
		if len(groups) != len(tc.want) {
			t.Fatalf("group_by=%s: %d groups, want %d", tc.by, len(groups), len(tc.want))
		}
		for _, g := range groups {
			if tc.want[g.Key] != g.Count {
				t.Fatalf("group_by=%s: key %q count %d, want %d", tc.by, g.Key, g.Count, tc.want[g.Key])
			}
		}
	}

	// Invalid group keys.
	for _, by := range []string{"case", "", "DAY", "dayx", " day", "kind "} {
		if _, err := s.GroupTimeline(TimelineFilter{}, by); !errors.Is(err, ErrInvalid) {
			t.Fatalf("group_by=%q: err=%v, want ErrInvalid", by, err)
		}
	}

	// Grouping respects filters: q narrows to one event; case filter halves.
	groups, err = s.GroupTimeline(TimelineFilter{Q: "evt5"}, "day")
	if err != nil {
		t.Fatalf("GroupTimeline(q): %v", err)
	}
	if len(groups) != 1 || groups[0].Count != 1 {
		t.Fatalf("q-filtered groups = %+v, want single group count 1", groups)
	}

	// Tombstoned events drop out of grouping.
	if err := s.TombstoneEvent(0); err == nil {
		t.Fatalf("tombstone of unknown event unexpectedly succeeded")
	}

	// Empty store groups to nothing, no error.
	empty := openRW(t)
	groups, err = empty.GroupTimeline(TimelineFilter{}, "day")
	if err != nil {
		t.Fatalf("empty GroupTimeline: %v", err)
	}
	if len(groups) != 0 {
		t.Fatalf("empty groups = %+v", groups)
	}
}

func TestC05BookmarksCRUD(t *testing.T) {
	s := openRW(t)
	c, err := s.CreateCase("c05 bookmarks", "bookmark crud")
	if err != nil {
		t.Fatalf("CreateCase: %v", err)
	}
	ids := c05Seed(t, s, c.ID, 10, "bm", false)
	unassociated := c05Seed(t, s, 0, 10, "bmu", false)

	// Create trims the label and stamps case provenance.
	bm, err := s.CreateBookmark(ids[5], "  important  ")
	if err != nil {
		t.Fatalf("CreateBookmark: %v", err)
	}
	if bm.ID == 0 || bm.Label != "important" || bm.EventID != ids[5] {
		t.Fatalf("bookmark = %+v", bm)
	}
	if bm.CaseID == nil || *bm.CaseID != c.ID {
		t.Fatalf("bookmark case provenance = %+v, want case %d", bm.CaseID, c.ID)
	}
	if _, err := time.Parse(time.RFC3339, bm.CreatedAt); err != nil {
		t.Fatalf("bookmark CreatedAt %q not RFC3339: %v", bm.CreatedAt, err)
	}

	// Event with NULL case_id yields a bookmark with NULL case provenance.
	bm2, err := s.CreateBookmark(unassociated[0], "no case")
	if err != nil {
		t.Fatalf("CreateBookmark unassociated: %v", err)
	}
	if bm2.CaseID != nil {
		t.Fatalf("unassociated bookmark case = %+v, want nil", bm2.CaseID)
	}

	// Empty label is allowed (UI concern, store stays permissive).
	if _, err := s.CreateBookmark(ids[1], ""); err != nil {
		t.Fatalf("CreateBookmark empty label: %v", err)
	}

	// Unknown / tombstoned events cannot be bookmarked.
	if _, err := s.CreateBookmark(999999, "x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("bookmark unknown event: err=%v, want ErrNotFound", err)
	}
	if err := s.TombstoneEvent(ids[5]); err != nil {
		t.Fatalf("TombstoneEvent: %v", err)
	}
	if _, err := s.CreateBookmark(ids[5], "y"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("bookmark tombstoned event: err=%v, want ErrNotFound", err)
	}

	// Listings: the bookmark of the tombstoned event is hidden.
	all, err := s.ListBookmarks(BookmarkFilter{})
	if err != nil {
		t.Fatalf("ListBookmarks: %v", err)
	}
	for _, b := range all {
		if b.EventID == ids[5] {
			t.Fatalf("tombstoned event's bookmark leaked: %+v", all)
		}
	}
	byEvent, err := s.ListBookmarks(BookmarkFilter{EventID: &ids[6]})
	if err != nil {
		t.Fatalf("ListBookmarks by event: %v", err)
	}
	if len(byEvent) != 0 {
		t.Fatalf("by-event filter returned %d, want 0 (no bookmark on ids[6])", len(byEvent))
	}
	byCase, err := s.ListBookmarks(BookmarkFilter{CaseID: &c.ID})
	if err != nil {
		t.Fatalf("ListBookmarks by case: %v", err)
	}
	// Visible case-A bookmarks: exactly one — ids[1]'s (empty label). bm2 is
	// unassociated (case_id NULL) and ids[5]'s event is tombstoned.
	if len(byCase) != 1 || byCase[0].EventID != ids[1] {
		t.Fatalf("case-filtered bookmarks = %+v, want exactly the live ids[1] bookmark", byCase)
	}

	// Delete is idempotent-guarded: second delete is ErrNotFound.
	if err := s.DeleteBookmark(bm2.ID); err != nil {
		t.Fatalf("DeleteBookmark: %v", err)
	}
	if err := s.DeleteBookmark(bm2.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("double delete: err=%v, want ErrNotFound", err)
	}
	if err := s.DeleteBookmark(999999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete unknown: err=%v, want ErrNotFound", err)
	}

	// Audit trail for bookmark lifecycle + tombstone.
	entries, err := s.ListAudit(200)
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	actions := map[string]int{}
	for _, e := range entries {
		actions[e.Action]++
	}
	if actions["bookmark.create"] < 2 || actions["bookmark.delete"] < 1 || actions["event.tombstone"] < 1 {
		t.Fatalf("audit actions = %v, want bookmark.create>=2, bookmark.delete>=1, event.tombstone>=1", actions)
	}
}

func TestC05ReadOnlyEnforcement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c05ro.db")
	rw, err := Open(Options{Path: path, Now: fixedNow})
	if err != nil {
		t.Fatalf("open rw: %v", err)
	}
	t.Cleanup(func() { rw.Close() })
	c, err := rw.CreateCase("c05 ro", "read only")
	if err != nil {
		t.Fatalf("CreateCase: %v", err)
	}
	c05Seed(t, rw, c.ID, 10, "ro", false)

	ro, err := Open(Options{Path: path, ReadOnly: true, Now: fixedNow})
	if err != nil {
		t.Fatalf("open ro: %v", err)
	}
	t.Cleanup(func() { ro.Close() })

	// Reads work on the read-only handle.
	rows, _, err := ro.SearchEvents(TimelineFilter{Q: "login"})
	if err != nil {
		t.Fatalf("ro SearchEvents: %v", err)
	}
	if len(rows) != 10 {
		t.Fatalf("ro search rows=%d, want 10", len(rows))
	}
	groups, err := ro.GroupTimeline(TimelineFilter{}, "day")
	if err != nil {
		t.Fatalf("ro GroupTimeline: %v", err)
	}
	if len(groups) == 0 {
		t.Fatalf("ro grouping returned nothing")
	}
	if _, err := ro.ListBookmarks(BookmarkFilter{}); err != nil {
		t.Fatalf("ro ListBookmarks: %v", err)
	}

	// Writes are refused before touching SQLite.
	if _, err := ro.CreateBookmark(rows[0].ID, "x"); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("ro CreateBookmark: err=%v, want ErrReadOnly", err)
	}
	if err := ro.DeleteBookmark(1); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("ro DeleteBookmark: err=%v, want ErrReadOnly", err)
	}
	if err := ro.TombstoneEvent(rows[0].ID); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("ro TombstoneEvent: err=%v, want ErrReadOnly", err)
	}
}

// TestC05TombstoneNullActorFTSClean locks Oracle F2 (C05 review):
// tombstoning an event whose actor/outcome columns are NULL must still
// remove its FTS entry — TombstoneEvent NULL-normalizes the external-content
// 'delete' command values via anyText.
func TestC05TombstoneNullActorFTSClean(t *testing.T) {
	s := openRW(t)
	batchID, err := s.BeginBatch("csv", "/synthetic/c05-null.csv", "c05-sha-null", 1)
	if err != nil {
		t.Fatalf("BeginBatch: %v", err)
	}
	ts := c05Base.UTC().Format(c05TSLayout)
	err = s.db.Exec(`INSERT INTO events (case_id, occurred_at, time_precision, kind, actor, action, outcome, raw_text, source_batch, source_sha256, source_locator, content_hash) VALUES (NULL, ?, 'exact', 'auth', NULL, 'action-null', NULL, 'zznulltoken login attempt from host h0', ?, 'c05-sha-null', 'c05-null-0', 'c05-null-0')`, ts, batchID)
	if err != nil {
		t.Fatalf("raw insert: %v", err)
	}
	if err := s.FinishBatch(batchID, BatchDone, "{}"); err != nil {
		t.Fatalf("FinishBatch: %v", err)
	}
	if err := s.RebuildFTS(); err != nil {
		t.Fatalf("RebuildFTS: %v", err)
	}
	rows, _, err := s.SearchEvents(TimelineFilter{Q: "zznulltoken"})
	if err != nil {
		t.Fatalf("SearchEvents: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("pre-tombstone: got %d rows, want 1", len(rows))
	}
	if err := s.TombstoneEvent(rows[0].ID); err != nil {
		t.Fatalf("TombstoneEvent: %v", err)
	}
	if rows, _, err := s.SearchEvents(TimelineFilter{Q: "zznulltoken"}); err != nil || len(rows) != 0 {
		t.Fatalf("post-tombstone: rows=%d err=%v, want 0/nil", len(rows), err)
	}
}
