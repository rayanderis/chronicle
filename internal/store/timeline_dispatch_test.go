package store

// C10 dispatch equivalence tests (independent review, 2026-12-23):
// the count-first selectivity dispatch in SearchEvents must never change
// results. Both shapes -- the FTS doclist JOIN and the events
// time-index EXISTS scan -- must return identical rows in identical
// order for the same filter, including tombstoned-event exclusion and
// where() facet filters. Branch selection under real gate conditions is
// exercised end-to-end by the C10 bench suite (broad-action 45.58 ms
// p95 in run 39 vs the historical 124.5 ms JOIN-only mode); these unit
// tests pin the shape-invariance contract via the threshold override.

import (
	"testing"
)

// forceThreshold pins c10BroadMatchThreshold for one test and restores
// the production value at cleanup. 0 forces the EXISTS shape for every
// nonempty match; a huge value forces the JOIN shape.
func forceThreshold(t *testing.T, v int) {
	t.Helper()
	old := c10BroadMatchThreshold
	c10BroadMatchThreshold = v
	t.Cleanup(func() { c10BroadMatchThreshold = old })
}

// rowKey renders the row fields whose content and order must be
// identical across both query shapes.
func rowKey(rows []EventRow) []string {
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.OccurredAt+"|"+r.Actor+"|"+r.Action+"|"+r.RawText+"|"+r.Locator)
	}
	return out
}

func TestC10DispatchShapeEquivalence(t *testing.T) {
	s := openRW(t)
	ids := c05Seed(t, s, 0, 30, "dispatch", false)
	// Tombstone one event inside the facet window below: both shapes
	// must exclude it through the index, never leak it.
	if err := s.TombstoneEvent(ids[7]); err != nil {
		t.Fatalf("TombstoneEvent: %v", err)
	}

	queries := []TimelineFilter{
		{Q: "login"},           // broad: indexed in every raw text
		{Q: "evt7"},            // selective: single token
		{Q: "h1"},              // host facet: i%7 == 1
		{Q: "login", Limit: 5}, // LIMIT plus next-cursor path
		{Q: "login", From: "2026-03-01T00:00:00.000000000Z", To: "2026-03-01T12:00:00.000000000Z"}, // where() facets incl. the tombstone
		{Q: "nonexistentzzz"}, // zero matches
		{Q: ""},               // filter-only path (control)
	}

	for qi, q := range queries {
		forceThreshold(t, 0)
		gotExists, nextExists, err := s.SearchEvents(q)
		if err != nil {
			t.Fatalf("query %d EXISTS shape: %v", qi, err)
		}
		forceThreshold(t, 1<<40)
		gotJoin, nextJoin, err := s.SearchEvents(q)
		if err != nil {
			t.Fatalf("query %d JOIN shape: %v", qi, err)
		}
		if len(gotExists) != len(gotJoin) {
			t.Fatalf("query %d: row count differs: EXISTS %d vs JOIN %d", qi, len(gotExists), len(gotJoin))
		}
		ke, kj := rowKey(gotExists), rowKey(gotJoin)
		for i := range ke {
			if ke[i] != kj[i] {
				t.Fatalf("query %d row %d differs: EXISTS %q vs JOIN %q", qi, i, ke[i], kj[i])
			}
		}
		if nextExists != nextJoin {
			t.Fatalf("query %d: next cursor differs: %q vs %q", qi, nextExists, nextJoin)
		}
	}
}

// TestC10DispatchTombstoneExclusion pins that a tombstoned event is
// excluded by both query shapes and that the live count is exact.
func TestC10DispatchTombstoneExclusion(t *testing.T) {
	s := openRW(t)
	ids := c05Seed(t, s, 0, 12, "tomb", false)
	if err := s.TombstoneEvent(ids[3]); err != nil {
		t.Fatalf("TombstoneEvent: %v", err)
	}
	for _, th := range []int{0, 1 << 40} {
		forceThreshold(t, th)
		rows, _, err := s.SearchEvents(TimelineFilter{Q: "login"})
		if err != nil {
			t.Fatalf("threshold %d: %v", th, err)
		}
		if len(rows) != 11 {
			t.Fatalf("threshold %d: want 11 live rows, got %d", th, len(rows))
		}
		for _, r := range rows {
			if r.ID == ids[3] {
				t.Fatalf("threshold %d: tombstoned event leaked", th)
			}
		}
	}
}
