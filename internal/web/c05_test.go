package web

// C05 HTTP-level acceptance tests (plan §8 C05): indexed timeline search,
// grouping, filtering, bookmarks CRUD and keyset paging over the JSON API.
// All data is synthetic; everything runs in-process against a temp SQLite
// file (no network, no live systems).

import (
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"chronicle/internal/store"
)

const c05WebTSLayout = "2006-01-02T15:04:05.000000000Z"

var c05WebBase = time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)

// c05WebSeed loads n synthetic events through the store API, optionally
// associating them with a fresh case, then rebuilds the FTS index. It
// returns the inserted event ids in seed order.
func c05WebSeed(t *testing.T, sv *Server, caseTitle string, n int) []int64 {
	t.Helper()
	var caseID int64
	if caseTitle != "" {
		c, err := sv.st.CreateCase(caseTitle, "C05 web test case")
		if err != nil {
			t.Fatalf("CreateCase: %v", err)
		}
		caseID = c.ID
	}
	batchID, err := sv.st.BeginBatch("csv", "/synthetic/c05.csv", "sha256:c05web", int64(n)*64)
	if err != nil {
		t.Fatalf("BeginBatch: %v", err)
	}
	events := make([]store.Event, 0, n)
	for i := 0; i < n; i++ {
		events = append(events, store.Event{
			OccurredAt:    c05WebBase.Add(time.Duration(i) * time.Minute).Format(c05WebTSLayout),
			TimePrecision: "second",
			Kind:          fmt.Sprintf("kind%d", i%3),
			Actor:         fmt.Sprintf("user%d", i%2),
			Action:        fmt.Sprintf("act%d", i%2),
			Outcome:       []string{"success", "failure", ""}[i%3],
			RawText:       fmt.Sprintf("evt%d login attempt from host h%d", i, i),
			SourceLocator: fmt.Sprintf("line:%d", i),
			ContentHash:   fmt.Sprintf("c05web-hash-%08d", i),
		})
	}
	results, err := sv.st.LoadEvents(batchID, "sha256:c05web", events, nil)
	if err != nil {
		t.Fatalf("LoadEvents: %v", err)
	}
	ids := make([]int64, 0, n)
	for _, res := range results {
		if res.Status != store.RecordOK {
			t.Fatalf("LoadEvents result status = %q, want %q", res.Status, store.RecordOK)
		}
		ids = append(ids, res.EventID)
	}
	if len(ids) != n {
		t.Fatalf("seeded %d events, want %d", len(ids), n)
	}
	if caseID != 0 {
		if _, err := sv.st.AssociateBatchesToCase(caseID, []int64{batchID}); err != nil {
			t.Fatalf("AssociateBatchesToCase: %v", err)
		}
	}
	if err := sv.st.RebuildFTS(); err != nil {
		t.Fatalf("RebuildFTS: %v", err)
	}
	return ids
}

// TestC05SearchRouteBasic covers the q search path, the filter-only path,
// every structured filter, keyset paging and FTS injection neutralisation.
func TestC05SearchRouteBasic(t *testing.T) {
	sv, _ := newTestServer(t, false)
	c05WebSeed(t, sv, "c05 search case", 30)

	// q matches exactly one event: unicode61 tokenises "evt5" as one token,
	// so evt50..evt59 do NOT match (no globbing).
	rr := do(t, sv, "GET", "/api/timeline/search?q=evt5", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("search status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
	body := decodeBody(t, rr)
	if got := num(body, "count"); got != 1 {
		t.Fatalf("q=evt5 count = %d, want 1", got)
	}

	// q matching every seeded event (the raw text of all 30 contains "login").
	rr = do(t, sv, "GET", "/api/timeline/search?q=login", nil)
	body = decodeBody(t, rr)
	if got := num(body, "count"); got != 30 {
		t.Fatalf("q=login count = %d, want 30", got)
	}
	if next, _ := body["next_cursor"].(string); next != "" {
		t.Fatalf("next_cursor = %q, want empty (all 30 fit in one page)", next)
	}

	// Filter-only path (no q): structured filters compose with AND.
	rr = do(t, sv, "GET", "/api/timeline/search?kind=kind0", nil)
	body = decodeBody(t, rr)
	if got := num(body, "count"); got != 10 {
		t.Fatalf("kind=kind0 count = %d, want 10", got)
	}
	rr = do(t, sv, "GET", "/api/timeline/search?actor=user1&outcome=failure", nil)
	body = decodeBody(t, rr)
	// actor=user1 → i%2==1 → i odd (15); of those outcome=failure → i%3==2
	// and i odd → i ≡ 5 (mod 6) → i in {5,11,17,23,29} → 5 events.
	if got := num(body, "count"); got != 5 {
		t.Fatalf("actor=user1&outcome=failure count = %d, want 5", got)
	}

	// Case filter: the seeded events belong to case 1; an unlinked case
	// filter yields 0 rows without error.
	rr = do(t, sv, "GET", "/api/timeline/search?case_id=1", nil)
	body = decodeBody(t, rr)
	if got := num(body, "count"); got != 30 {
		t.Fatalf("case_id=1 count = %d, want 30", got)
	}
	rr = do(t, sv, "GET", "/api/timeline/search?case_id=999", nil)
	body = decodeBody(t, rr)
	if got := num(body, "count"); got != 0 {
		t.Fatalf("case_id=999 count = %d, want 0", got)
	}

	// Time-window filter: from = first 10 minutes' worth (i < 10).
	from := c05WebBase.Add(10 * time.Minute).Format(c05WebTSLayout)
	rr = do(t, sv, "GET", "/api/timeline/search?from="+from, nil)
	body = decodeBody(t, rr)
	if got := num(body, "count"); got != 20 {
		t.Fatalf("from=%s count = %d, want 20", from, got)
	}

	// Keyset paging: walk all 30 events in pages of 7; no duplicates,
	// deterministic order, cursor empty on the final page.
	seen := make(map[int64]bool)
	cursor := ""
	pages := 0
	for {
		target := "/api/timeline/search?q=login&limit=7"
		if cursor != "" {
			target += "&cursor=" + cursor
		}
		rr := do(t, sv, "GET", target, nil)
		if rr.Code != http.StatusOK {
			t.Fatalf("page status = %d: %s", rr.Code, rr.Body.String())
		}
		body := decodeBody(t, rr)
		events, _ := body["events"].([]any)
		for _, raw := range events {
			m, _ := raw.(map[string]any)
			id := num(m, "id")
			if seen[id] {
				t.Fatalf("duplicate event id %d across pages", id)
			}
			seen[id] = true
		}
		pages++
		cursor, _ = body["next_cursor"].(string)
		if cursor == "" {
			break
		}
		if pages > 10 {
			t.Fatalf("paging did not converge after %d pages", pages)
		}
	}
	if len(seen) != 30 {
		t.Fatalf("paged %d unique events, want 30", len(seen))
	}
	if pages != 5 { // 7*4=28 < 30 → 5 pages
		t.Fatalf("pages = %d, want 5", pages)
	}

	// FTS injection neutralisation: "evt5 OR evt6" is sanitised into three
	// literal ANDed tokens; no event contains the token "or", so 0 rows
	// and NO error (the query never reaches the parser as syntax).
	rr = do(t, sv, "GET", "/api/timeline/search?q=evt5+OR+evt6", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("injection q status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
	body = decodeBody(t, rr)
	if got := num(body, "count"); got != 0 {
		t.Fatalf("injection q count = %d, want 0", got)
	}
}

// TestC05SearchRouteBadParams asserts 400s for malformed inputs.
func TestC05SearchRouteBadParams(t *testing.T) {
	sv, _ := newTestServer(t, false)
	c05WebSeed(t, sv, "", 5)
	bad := []string{
		"/api/timeline/search?case_id=abc",
		"/api/timeline/search?case_id=0",
		"/api/timeline/search?case_id=-1",
		"/api/timeline/search?limit=0",
		"/api/timeline/search?limit=abc",
		"/api/timeline/search?from=notatime",
		"/api/timeline/search?cursor=!!!not-base64!!!",
	}
	for _, target := range bad {
		rr := do(t, sv, "GET", target, nil)
		if rr.Code != http.StatusBadRequest {
			t.Errorf("%s → status %d, want 400: %s", target, rr.Code, rr.Body.String())
		}
	}
}

// TestC05GroupsRoute covers grouping counts, filter composition and the
// by-whitelist 400 path.
func TestC05GroupsRoute(t *testing.T) {
	sv, _ := newTestServer(t, false)
	c05WebSeed(t, sv, "", 30)

	// by=kind → three balanced groups.
	rr := do(t, sv, "GET", "/api/timeline/groups?by=kind", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("groups status = %d: %s", rr.Code, rr.Body.String())
	}
	body := decodeBody(t, rr)
	groups, _ := body["groups"].([]any)
	if len(groups) != 3 {
		t.Fatalf("by=kind groups = %d, want 3", len(groups))
	}
	for _, raw := range groups {
		m, _ := raw.(map[string]any)
		if got := num(m, "count"); got != 10 {
			t.Errorf("group %v count = %d, want 10", m, got)
		}
	}

	// by=actor → two groups; by=day → one group (all events same day).
	rr = do(t, sv, "GET", "/api/timeline/groups?by=actor", nil)
	body = decodeBody(t, rr)
	if groups, _ = body["groups"].([]any); len(groups) != 2 {
		t.Fatalf("by=actor groups = %d, want 2", len(groups))
	}
	rr = do(t, sv, "GET", "/api/timeline/groups?by=day", nil)
	body = decodeBody(t, rr)
	if groups, _ = body["groups"].([]any); len(groups) != 1 {
		t.Fatalf("by=day groups = %d, want 1", len(groups))
	}

	// Grouping composes with filters: actor=user0 → 15 events across the
	// three kinds (i%2==0 → i in {0,2,...,28}; kind=i%3 → 5 each).
	rr = do(t, sv, "GET", "/api/timeline/groups?by=kind&actor=user0", nil)
	body = decodeBody(t, rr)
	if groups, _ = body["groups"].([]any); len(groups) != 3 {
		t.Fatalf("by=kind&actor=user0 groups = %d, want 3", len(groups))
	}
	for _, raw := range groups {
		m, _ := raw.(map[string]any)
		if got := num(m, "count"); got != 5 {
			t.Errorf("filtered group %v count = %d, want 5", m, got)
		}
	}

	// Whitelist enforcement.
	for _, by := range []string{"bogus", "CASE", "kind ", ""} {
		target := "/api/timeline/groups?by=" + url.QueryEscape(by)
		rr := do(t, sv, "GET", target, nil)
		if rr.Code != http.StatusBadRequest {
			t.Errorf("by=%q → status %d, want 400", by, rr.Code)
		}
	}
}

// TestC05BookmarkRoutes covers bookmark CRUD, case provenance, label
// trimming, tombstoned-event protection and the read-only 405 path.
func TestC05BookmarkRoutes(t *testing.T) {
	sv, _ := newTestServer(t, false)
	ids := c05WebSeed(t, sv, "c05 bookmark case", 5)

	// Create: label is trimmed; case_id provenance follows the event.
	rr := do(t, sv, "POST", "/api/bookmarks", map[string]any{
		"event_id": ids[0], "label": "  keep an eye on this  ",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("POST bookmark status = %d, want 201: %s", rr.Code, rr.Body.String())
	}
	body := decodeBody(t, rr)
	bm, _ := body["bookmark"].(map[string]any)
	if got := bm["label"].(string); got != "keep an eye on this" {
		t.Errorf("label = %q, want trimmed %q", got, "keep an eye on this")
	}
	if got := num(bm, "case_id"); got != 1 {
		t.Errorf("case_id = %d, want 1 (event provenance)", got)
	}
	if got := num(bm, "event_id"); got != ids[0] {
		t.Errorf("event_id = %d, want %d", got, ids[0])
	}
	bmID := num(bm, "id")

	// Create against a missing event → 404.
	rr = do(t, sv, "POST", "/api/bookmarks", map[string]any{
		"event_id": 999999, "label": "ghost",
	})
	if rr.Code != http.StatusNotFound {
		t.Errorf("POST bookmark missing event → %d, want 404", rr.Code)
	}

	// List: unfiltered, event-filtered and case-filtered.
	rr = do(t, sv, "GET", "/api/bookmarks", nil)
	body = decodeBody(t, rr)
	if got := num(body, "count"); got != 1 {
		t.Errorf("list count = %d, want 1", got)
	}
	rr = do(t, sv, "GET", fmt.Sprintf("/api/bookmarks?event_id=%d", ids[0]), nil)
	body = decodeBody(t, rr)
	if got := num(body, "count"); got != 1 {
		t.Errorf("event-filtered list count = %d, want 1", got)
	}
	rr = do(t, sv, "GET", "/api/bookmarks?case_id=1", nil)
	body = decodeBody(t, rr)
	if got := num(body, "count"); got != 1 {
		t.Errorf("case-filtered list count = %d, want 1", got)
	}
	rr = do(t, sv, "GET", "/api/bookmarks?event_id=abc", nil)
	if rr.Code != http.StatusBadRequest {
		t.Errorf("bad event_id filter → %d, want 400", rr.Code)
	}

	// Delete: 204 then 404 on the second attempt; the list empties.
	rr = do(t, sv, "DELETE", fmt.Sprintf("/api/bookmarks/%d", bmID), nil)
	if rr.Code != http.StatusNoContent {
		t.Errorf("DELETE bookmark → %d, want 204", rr.Code)
	}
	rr = do(t, sv, "DELETE", fmt.Sprintf("/api/bookmarks/%d", bmID), nil)
	if rr.Code != http.StatusNotFound {
		t.Errorf("second DELETE bookmark → %d, want 404", rr.Code)
	}
	rr = do(t, sv, "GET", "/api/bookmarks", nil)
	body = decodeBody(t, rr)
	if got := num(body, "count"); got != 0 {
		t.Errorf("list after delete count = %d, want 0", got)
	}

	// Bookmarking a tombstoned event → 404 (no bookmark can point at a
	// dead event, matching the list join-back).
	rr = do(t, sv, "DELETE", fmt.Sprintf("/api/events/%d", ids[1]), nil)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("DELETE event → %d, want 204", rr.Code)
	}
	rr = do(t, sv, "POST", "/api/bookmarks", map[string]any{
		"event_id": ids[1], "label": "dead",
	})
	if rr.Code != http.StatusNotFound {
		t.Errorf("POST bookmark on tombstoned event → %d, want 404", rr.Code)
	}
}

// TestC05TombstoneLeakFree asserts a tombstoned event disappears from
// search, groups and the event list the moment it is tombstoned.
func TestC05TombstoneLeakFree(t *testing.T) {
	sv, _ := newTestServer(t, false)
	ids := c05WebSeed(t, sv, "", 10)

	rr := do(t, sv, "DELETE", fmt.Sprintf("/api/events/%d", ids[3]), nil)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("DELETE event → %d, want 204", rr.Code)
	}
	// Second delete → 404 (already tombstoned).
	rr = do(t, sv, "DELETE", fmt.Sprintf("/api/events/%d", ids[3]), nil)
	if rr.Code != http.StatusNotFound {
		t.Errorf("second DELETE event → %d, want 404", rr.Code)
	}

	// Search no longer returns it (join-back + index delete).
	rr = do(t, sv, "GET", "/api/timeline/search?q=login", nil)
	body := decodeBody(t, rr)
	if got := num(body, "count"); got != 9 {
		t.Errorf("search after tombstone count = %d, want 9", got)
	}
	// The tombstoned event's unique text is gone from search entirely.
	// ids[3] is the database rowid; the seed's raw-text token is "evt3"
	// (seed index 3), which is what the FTS index actually contains.
	rr = do(t, sv, "GET", "/api/timeline/search?q=evt3", nil)
	body = decodeBody(t, rr)
	if got := num(body, "count"); got != 0 {
		t.Errorf("search q=evt3 after tombstone count = %d, want 0", got)
	}
	// Groups shrink accordingly.
	rr = do(t, sv, "GET", "/api/timeline/groups?by=kind", nil)
	body = decodeBody(t, rr)
	total := int64(0)
	if groups, ok := body["groups"].([]any); ok {
		for _, raw := range groups {
			m, _ := raw.(map[string]any)
			total += num(m, "count")
		}
	}
	if total != 9 {
		t.Errorf("groups total after tombstone = %d, want 9", total)
	}
	// The C04 event list also honours the tombstone.
	rr = do(t, sv, "GET", "/api/events?limit=100", nil)
	body = decodeBody(t, rr)
	if got := num(body, "count"); got != 9 {
		t.Errorf("event list after tombstone count = %d, want 9", got)
	}
}

// TestC05ReadOnlyMode asserts GETs pass through and mutations 405.
func TestC05ReadOnlyMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shared.db")
	rw, _ := newTestServerAt(t, path, false)
	ids := c05WebSeed(t, rw, "", 5)
	_ = ids

	ro, _ := newTestServerAt(t, path, true)

	rr := do(t, ro, "GET", "/api/timeline/search?q=login", nil)
	if rr.Code != http.StatusOK {
		t.Errorf("RO search → %d, want 200", rr.Code)
	}
	rr = do(t, ro, "GET", "/api/timeline/groups?by=kind", nil)
	if rr.Code != http.StatusOK {
		t.Errorf("RO groups → %d, want 200", rr.Code)
	}
	rr = do(t, ro, "GET", "/api/bookmarks", nil)
	if rr.Code != http.StatusOK {
		t.Errorf("RO bookmarks → %d, want 200", rr.Code)
	}
	rr = do(t, ro, "POST", "/api/bookmarks", map[string]any{"event_id": 1, "label": "x"})
	if rr.Code != http.StatusMethodNotAllowed {
		t.Errorf("RO POST bookmark → %d, want 405", rr.Code)
	}
	rr = do(t, ro, "DELETE", "/api/bookmarks/1", nil)
	if rr.Code != http.StatusMethodNotAllowed {
		t.Errorf("RO DELETE bookmark → %d, want 405", rr.Code)
	}
	rr = do(t, ro, "DELETE", "/api/events/1", nil)
	if rr.Code != http.StatusMethodNotAllowed {
		t.Errorf("RO DELETE event → %d, want 405", rr.Code)
	}
}

// TestC05EmptyResultShape locks Oracle F3 (C05 review): empty result
// envelopes marshal as [] rather than null, so JSON consumers never have
// to special-case a null array.
func TestC05EmptyResultShape(t *testing.T) {
	sv, _ := newTestServer(t, false)

	rr := do(t, sv, "GET", "/api/timeline/search?q=zzz-no-such-token", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("search → %d, want 200", rr.Code)
	}
	body := decodeBody(t, rr)
	if got := num(body, "count"); got != 0 {
		t.Errorf("count = %d, want 0", got)
	}
	if ev, ok := body["events"].([]any); !ok || len(ev) != 0 {
		t.Errorf("events = %T %#v, want empty []", body["events"], body["events"])
	}

	rr = do(t, sv, "GET", "/api/timeline/groups?by=kind", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("groups → %d, want 200", rr.Code)
	}
	body = decodeBody(t, rr)
	if gr, ok := body["groups"].([]any); !ok || len(gr) != 0 {
		t.Errorf("groups = %T %#v, want empty []", body["groups"], body["groups"])
	}

	rr = do(t, sv, "GET", "/api/bookmarks", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("bookmarks → %d, want 200", rr.Code)
	}
	body = decodeBody(t, rr)
	if bm, ok := body["bookmarks"].([]any); !ok || len(bm) != 0 {
		t.Errorf("bookmarks = %T %#v, want empty []", body["bookmarks"], body["bookmarks"])
	}
}
