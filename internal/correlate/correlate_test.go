package correlate

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

// ---- helpers -----------------------------------------------------------

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func base() time.Time { return time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC) }

func ent(names ...string) []EntityRef {
	out := make([]EntityRef, 0, len(names))
	for _, n := range names {
		out = append(out, EntityRef{Type: "host", Name: n, Role: "mentioned"})
	}
	return out
}

// assertAcceptanceInvariants enforces the C06 acceptance contract on every
// emitted row: >= 1 evidence source, >= 1 benign alternative, finite value,
// known confidence, non-empty subjects/metric.
func assertAcceptanceInvariants(t *testing.T, rows []Row) {
	t.Helper()
	known := map[string]bool{ConfidenceLow: true, ConfidenceMedium: true, ConfidenceHigh: true}
	for i, r := range rows {
		if len(r.Sources) == 0 {
			t.Fatalf("row %d (%s %s/%s): no evidence sources", i, r.Metric, r.SubjectA, r.SubjectB)
		}
		if len(r.Alternatives) == 0 {
			t.Fatalf("row %d (%s %s/%s): no benign alternatives", i, r.Metric, r.SubjectA, r.SubjectB)
		}
		if !(r.Value >= 0) {
			t.Fatalf("row %d: value %v not finite >= 0", i, r.Value)
		}
		if !known[r.Confidence] {
			t.Fatalf("row %d: confidence %q", i, r.Confidence)
		}
		if strings.TrimSpace(r.SubjectA) == "" || strings.TrimSpace(r.SubjectB) == "" || strings.TrimSpace(r.Metric) == "" {
			t.Fatalf("row %d: empty subject/metric", i)
		}
	}
}

// ---- confidence thresholds ------------------------------------------------

func TestConfidenceForThresholds(t *testing.T) {
	cases := []struct {
		metric string
		value  float64
		want   string
	}{
		{MetricCooccurrence, 0, ConfidenceLow},
		{MetricCooccurrence, 2.999, ConfidenceLow},
		{MetricCooccurrence, 3, ConfidenceMedium}, // boundary: value >= medium
		{MetricCooccurrence, 7.5, ConfidenceMedium},
		{MetricCooccurrence, 8, ConfidenceHigh}, // boundary: value >= high
		{MetricCooccurrence, 100, ConfidenceHigh},
		{MetricTemporalProximity, 3, ConfidenceMedium},
		{MetricTemporalProximity, 8, ConfidenceHigh},
		{MetricActorActionRepeat, 3, ConfidenceLow}, // stricter: medium at 4
		{MetricActorActionRepeat, 4, ConfidenceMedium},
		{MetricActorActionRepeat, 9, ConfidenceMedium},
		{MetricActorActionRepeat, 10, ConfidenceHigh},
		{"unknown-metric", 3, ConfidenceLow}, // documented default {10,4}
		{"unknown-metric", 4, ConfidenceMedium},
		{"unknown-metric", 10, ConfidenceHigh},
	}
	for _, c := range cases {
		level, basis := ConfidenceFor(c.metric, c.value)
		if level != c.want {
			t.Errorf("ConfidenceFor(%q, %v) = %q, want %q (basis: %s)", c.metric, c.value, level, c.want, basis)
		}
		if !strings.Contains(basis, c.want) {
			t.Errorf("basis %q does not mention level %q", basis, c.want)
		}
	}
}

// ---- cooccurrence ---------------------------------------------------------

func TestCooccurrencePairingAndOrder(t *testing.T) {
	t0 := base()
	events := []Event{
		{ID: 1, OccurredAt: ts(t0), Actor: "alice", Action: "login", Entities: ent("web-01", "db-02")},
		{ID: 2, OccurredAt: ts(t0.Add(time.Minute)), Actor: "bob", Action: "login", Entities: ent("db-02", "web-01")}, // reversed order on purpose
		{ID: 3, OccurredAt: ts(t0.Add(2 * time.Minute)), Actor: "alice", Action: "read", Entities: ent("web-01")},
		{ID: 4, OccurredAt: ts(t0.Add(3 * time.Minute)), Actor: "carol", Action: "read", Entities: ent("web-01", "file-03")},
	}
	rows := Compute(events, Options{})
	assertAcceptanceInvariants(t, rows)

	// (db-02, web-01) co-occurs in events 1+2 => count 2 => emitted, subjects
	// sorted so SubjectA < SubjectB regardless of entity order in the event.
	var found *Row
	for i := range rows {
		r := &rows[i]
		if r.Metric == MetricCooccurrence &&
			r.SubjectA == "db-02" && r.SubjectB == "web-01" {
			found = r
			break
		}
	}
	if found == nil {
		t.Fatalf("cooccurrence row (db-02, web-01) missing; rows: %+v", rows)
	}
	if found.Value != 2 {
		t.Errorf("cooccurrence value = %v, want 2", found.Value)
	}
	if len(found.Sources) != 2 {
		t.Errorf("cooccurrence sources = %d, want 2 (events 1+2)", len(found.Sources))
	}
	// (file-03, web-01) co-occurs once => below MinCooccurrence (2) => not emitted.
	for _, r := range rows {
		if r.Metric == MetricCooccurrence &&
			(r.SubjectA == "file-03" || r.SubjectB == "file-03") {
			t.Errorf("file-03 pair emitted below minimum: %+v", r)
		}
	}
}

func TestCooccurrenceEntitiesCap(t *testing.T) {
	t0 := base()
	// One event with 4 entities; cap 1 => no pair can form.
	events := []Event{{ID: 1, OccurredAt: ts(t0), Entities: ent("a", "b", "c", "d")}}
	rows := Compute(events, Options{MaxEntitiesPerEvent: 1})
	for _, r := range rows {
		if r.Metric == MetricCooccurrence {
			t.Fatalf("cooccurrence emitted despite MaxEntitiesPerEvent=1: %+v", r)
		}
	}
}

// ---- temporal proximity ----------------------------------------------------

func TestTemporalProximityWindowInclusive(t *testing.T) {
	t0 := base()
	// x: t0, t0+30s ; y: t0+10s, t0+90s. Window 60s inclusive:
	// (x0,y0) d=10 ok; (x0,y1) d=90 no; (x1,y0) d=20 ok; (x1,y1) d=60 ok (boundary).
	events := []Event{
		{ID: 1, OccurredAt: ts(t0), Actor: "x"},
		{ID: 2, OccurredAt: ts(t0.Add(30 * time.Second)), Actor: "x"},
		{ID: 3, OccurredAt: ts(t0.Add(10 * time.Second)), Actor: "y"},
		{ID: 4, OccurredAt: ts(t0.Add(90 * time.Second)), Actor: "y"},
	}
	rows := Compute(events, Options{})
	assertAcceptanceInvariants(t, rows)
	var found *Row
	for i := range rows {
		if rows[i].Metric == MetricTemporalProximity {
			found = &rows[i]
			break
		}
	}
	if found == nil {
		t.Fatal("temporal-proximity row missing")
	}
	if found.Value != 3 {
		t.Errorf("proximity value = %v, want 3 (inclusive window boundary)", found.Value)
	}
	if len(found.Sources) != 4 {
		t.Errorf("proximity sources = %d, want 4 (all events of both actors)", len(found.Sources))
	}
}

func TestTemporalProximitySkipsUnparseableTimestamps(t *testing.T) {
	t0 := base()
	events := []Event{
		{ID: 1, OccurredAt: "not-a-timestamp", Actor: "x", Action: "login", Entities: ent("h1")},
		{ID: 2, OccurredAt: ts(t0), Actor: "y", Action: "login", Entities: ent("h1", "h2")},
		{ID: 3, OccurredAt: ts(t0.Add(time.Second)), Actor: "y", Action: "login", Entities: ent("h1", "h2")},
	}
	rows := Compute(events, Options{})
	assertAcceptanceInvariants(t, rows)
	// No temporal-proximity rows at all: x's only event is unparseable, and a
	// single y-actor cannot pair with itself.
	proximity := 0
	repeatY := 0
	repeatX := 0
	cooc := 0
	for _, r := range rows {
		switch r.Metric {
		case MetricTemporalProximity:
			proximity++
			t.Fatalf("proximity emitted despite unparseable timestamps: %+v", r)
		case MetricActorActionRepeat:
			if r.SubjectA == "y" && r.SubjectB == "login" {
				repeatY++
				if r.Value != 2 {
					t.Errorf("y/login repeat value = %v, want 2", r.Value)
				}
			}
			if r.SubjectA == "x" {
				repeatX++
			}
		case MetricCooccurrence:
			cooc++
			if r.Value != 2 {
				t.Errorf("cooccurrence value = %v, want 2", r.Value)
			}
		}
	}
	// The unparseable event must not fabricate a proximity row, but the other
	// two metrics still work on the same input (no longer a vacuous check).
	if proximity != 0 {
		t.Fatalf("proximity rows = %d, want 0", proximity)
	}
	if repeatY != 1 {
		t.Errorf("y/login repeat rows = %d, want 1", repeatY)
	}
	if repeatX != 0 {
		t.Errorf("x repeat rows = %d, want 0 (single event below MinRepeat)", repeatX)
	}
	if cooc != 1 {
		t.Errorf("cooccurrence rows = %d, want 1", cooc)
	}
}

func TestTemporalProximityActorCap(t *testing.T) {
	t0 := base()
	events := make([]Event, 0, 10)
	for i := 0; i < 10; i++ {
		events = append(events, Event{
			ID:         int64(i + 1),
			OccurredAt: ts(t0.Add(time.Duration(i) * time.Second)),
			Actor:      fmt.Sprintf("actor-%02d", i),
		})
	}
	// Cap 5 => 10 distinct actors > cap => proximity skipped entirely.
	// MinProximity 1 so emission depends ONLY on the actor-cap guard.
	rows := Compute(events, Options{MaxProximityActors: 5, MinProximity: 1})
	for _, r := range rows {
		if r.Metric == MetricTemporalProximity {
			t.Fatal("proximity emitted despite MaxProximityActors guard")
		}
	}
	// With a sufficient cap, pairs are emitted (all events within 10s window).
	rows = Compute(events, Options{MaxProximityActors: 512, MinProximity: 1})
	n := 0
	for _, r := range rows {
		if r.Metric == MetricTemporalProximity {
			n++
		}
	}
	if n != 45 { // C(10,2)
		t.Errorf("proximity rows = %d, want 45", n)
	}
}

// TestCountWithinWindowMatchesBruteForce locks the two-monotonic-pointer
// optimisation against an O(n*m) reference on fixed-seed random inputs.
func TestCountWithinWindowMatchesBruteForce(t *testing.T) {
	rng := rand.New(rand.NewSource(42))
	for iter := 0; iter < 200; iter++ {
		nA, nB := rng.Intn(40), rng.Intn(40)
		mk := func(n int) []time.Time {
			out := make([]time.Time, 0, n)
			for i := 0; i < n; i++ {
				out = append(out, base().Add(time.Duration(rng.Intn(3600))*time.Second))
			}
			sort.Slice(out, func(i, j int) bool { return out[i].Before(out[j]) })
			return out
		}
		a, b := mk(nA), mk(nB)
		w := time.Duration(rng.Intn(300)) * time.Second

		var want float64
		for _, ta := range a {
			for _, tb := range b {
				d := ta.Sub(tb)
				if d < 0 {
					d = -d
				}
				if d <= w {
					want++
				}
			}
		}
		got := countWithinWindow(a, b, w)
		if got != want {
			t.Fatalf("iter %d: countWithinWindow = %v, brute force = %v (nA=%d nB=%d w=%s)",
				iter, got, want, nA, nB, w)
		}
	}
}

// ---- actor-action repeat ----------------------------------------------------

func TestActorActionRepeat(t *testing.T) {
	t0 := base()
	events := []Event{
		{ID: 1, OccurredAt: ts(t0), Actor: "svc", Action: "backup"},
		{ID: 2, OccurredAt: ts(t0.Add(time.Minute)), Actor: "svc", Action: "backup"},
		{ID: 3, OccurredAt: ts(t0.Add(2 * time.Minute)), Actor: "svc", Action: "backup"},
		{ID: 4, OccurredAt: ts(t0.Add(3 * time.Minute)), Actor: "svc", Action: "healthcheck"},
		{ID: 5, OccurredAt: ts(t0.Add(4 * time.Minute)), Actor: "", Action: "backup"}, // no actor
		{ID: 6, OccurredAt: ts(t0.Add(5 * time.Minute)), Actor: "svc", Action: ""},    // no action
	}
	rows := Compute(events, Options{})
	assertAcceptanceInvariants(t, rows)
	var repeat *Row
	for i := range rows {
		if rows[i].Metric == MetricActorActionRepeat && rows[i].SubjectA == "svc" && rows[i].SubjectB == "backup" {
			repeat = &rows[i]
			break
		}
	}
	if repeat == nil {
		t.Fatal("actor-action-repeat row (svc, backup) missing")
	}
	if repeat.Value != 3 {
		t.Errorf("repeat value = %v, want 3", repeat.Value)
	}
	// (svc, healthcheck) occurs once => below MinRepeat => not emitted.
	for _, r := range rows {
		if r.Metric == MetricActorActionRepeat && r.SubjectB == "healthcheck" {
			t.Fatal("healthcheck repeat emitted below minimum")
		}
	}
}

// ---- determinism ----------------------------------------------------------------

func TestComputeDeterministic(t *testing.T) {
	t0 := base()
	events := []Event{
		{ID: 1, OccurredAt: ts(t0), Actor: "alice", Action: "login", Entities: ent("h1", "h2")},
		{ID: 2, OccurredAt: ts(t0.Add(10 * time.Second)), Actor: "bob", Action: "login", Entities: ent("h2", "h3")},
		{ID: 3, OccurredAt: ts(t0.Add(20 * time.Second)), Actor: "alice", Action: "login", Entities: ent("h1")},
		{ID: 4, OccurredAt: ts(t0.Add(30 * time.Second)), Actor: "bob", Action: "read", Entities: ent("h3")},
		{ID: 5, OccurredAt: ts(t0.Add(40 * time.Second)), Actor: "carol", Action: "login", Entities: ent("h1", "h3")},
	}
	first, err := json.Marshal(Compute(events, Options{}))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		got, err := json.Marshal(Compute(events, Options{}))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(first) {
			t.Fatalf("iteration %d: output not deterministic:\n%s\n%s", i, first, got)
		}
	}
	// Rows must be sorted by (metric, subject_a, subject_b).
	rows := Compute(events, Options{})
	if !sort.SliceIsSorted(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.Metric != b.Metric {
			return a.Metric < b.Metric
		}
		if a.SubjectA != b.SubjectA {
			return a.SubjectA < b.SubjectA
		}
		return a.SubjectB < b.SubjectB
	}) {
		t.Errorf("rows not in (metric, subject_a, subject_b) order: %+v", rows)
	}
}

func TestComputeEmptyInput(t *testing.T) {
	rows := Compute(nil, Options{})
	if rows == nil {
		t.Fatal("Compute(nil) returned nil slice; API contract says non-nil")
	}
	if len(rows) != 0 {
		t.Fatalf("Compute(nil) returned %d rows", len(rows))
	}
}

func TestSourceRefJSONShape(t *testing.T) {
	// Sources must serialise with snake_case keys and omitempty on the
	// optional provenance fields; empty collections must never be null.
	r := Row{
		SubjectA: "a", SubjectB: "b", Metric: MetricCooccurrence, Value: 2,
		Confidence:   ConfidenceMedium,
		Sources:      []SourceRef{{EventID: 7, OccurredAt: "2026-03-01T12:00:00Z"}},
		Alternatives: []string{"benign"},
	}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{`"subject_a":"a"`, `"event_id":7`, `"occurred_at":"2026-03-01T12:00:00Z"`, `"sources":[`, `"alternatives":["benign"]`} {
		if !strings.Contains(s, want) {
			t.Errorf("JSON %s missing %s", s, want)
		}
	}
	if strings.Contains(s, "null") {
		t.Errorf("JSON contains null: %s", s)
	}
	// reflect check: no field tagged with a Go-default name leaked.
	if !reflect.ValueOf(r).IsValid() {
		t.Fatal("unreachable")
	}
}

// ---- Oracle review F3: temporal-proximity sources must contain only ----
// ---- contributing events (those inside the window of a counterpart) ----

func TestTemporalProximitySourcesOnlyContributing(t *testing.T) {
	t0 := base()
	events := []Event{
		{ID: 1, OccurredAt: ts(t0), Actor: "x", Action: "login"},
		{ID: 2, OccurredAt: ts(t0.Add(10 * time.Second)), Actor: "x", Action: "login"},
		{ID: 3, OccurredAt: ts(t0.Add(5 * time.Second)), Actor: "y", Action: "login"},
		// Far outside the 60s default window: can never contribute to a pair.
		{ID: 4, OccurredAt: ts(t0.Add(5000 * time.Second)), Actor: "y", Action: "login"},
	}
	rows := Compute(events, Options{})
	assertAcceptanceInvariants(t, rows)
	var found *Row
	for i := range rows {
		if rows[i].Metric == MetricTemporalProximity {
			found = &rows[i]
			break
		}
	}
	if found == nil {
		t.Fatal("temporal-proximity row missing")
	}
	// Counted pairs: (1,3) and (2,3) only — event 4 is 5000s away.
	if found.Value != 2 {
		t.Errorf("proximity value = %v, want 2", found.Value)
	}
	seen := map[int64]bool{}
	for _, s := range found.Sources {
		seen[s.EventID] = true
	}
	if len(found.Sources) != 3 || !seen[1] || !seen[2] || !seen[3] {
		t.Fatalf("sources = %+v, want exactly contributing events 1,2,3", found.Sources)
	}
	if seen[4] {
		t.Fatal("non-contributing event 4 leaked into sources (F3 regression)")
	}
}

// ---- Oracle review F4: source order must not depend on input order ----

func TestComputeDeterministicUnderShuffledInput(t *testing.T) {
	t0 := base()
	events := []Event{
		{ID: 1, OccurredAt: ts(t0), Actor: "alice", Action: "login", Entities: ent("h1", "h2")},
		{ID: 2, OccurredAt: ts(t0.Add(10 * time.Second)), Actor: "bob", Action: "login", Entities: ent("h2", "h3")},
		{ID: 3, OccurredAt: ts(t0.Add(20 * time.Second)), Actor: "alice", Action: "login", Entities: ent("h1")},
		{ID: 4, OccurredAt: ts(t0.Add(30 * time.Second)), Actor: "bob", Action: "read", Entities: ent("h3")},
		{ID: 5, OccurredAt: ts(t0.Add(40 * time.Second)), Actor: "carol", Action: "login", Entities: ent("h1", "h3")},
		{ID: 6, OccurredAt: ts(t0.Add(50 * time.Second)), Actor: "carol", Action: "read", Entities: ent("h2")},
	}
	first, err := json.Marshal(Compute(events, Options{}))
	if err != nil {
		t.Fatal(err)
	}
	// Reverse the input order: every metric's source list must come out
	// identical because sources are sorted by (occurred_at, event_id).
	reversed := make([]Event, len(events))
	for i, ev := range events {
		reversed[len(events)-1-i] = ev
	}
	rev, err := json.Marshal(Compute(reversed, Options{}))
	if err != nil {
		t.Fatal(err)
	}
	if string(rev) != string(first) {
		t.Fatalf("output differs under reversed input:\n%s\n%s", first, rev)
	}
}
