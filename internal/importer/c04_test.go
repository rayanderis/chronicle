package importer

// C04 focused tests: D-10 uncertainty intervals, D-11 entity extraction,
// D-12 global entity dedupe.

import (
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"chronicle/internal/store"
)

// TestParseRFC3339Shapes covers D-10: sub-second -> exact degenerate
// point, second -> [t,t+1s), minute -> [floor,+1m), date-only ->
// [midnight,+24h). uncertaintyInterval returns (start, end) RFC3339
// strings in UTC at fixed width (nine fractional digits, C04 M1).
func TestParseRFC3339Shapes(t *testing.T) {
	tests := []struct {
		raw       string
		wantPrec  string
		wantStart string
		wantEnd   string
	}{
		{"2026-12-14T12:04:05.123000000Z", precSubSec, "2026-12-14T12:04:05.123000000Z", "2026-12-14T12:04:05.123000000Z"},
		{"2026-12-14T12:04:05Z", precSecond, "2026-12-14T12:04:05.000000000Z", "2026-12-14T12:04:06.000000000Z"},
		{"2026-12-14T12:04Z", precMinute, "2026-12-14T12:04:00.000000000Z", "2026-12-14T12:05:00.000000000Z"},
		{"2026-12-14", precDay, "2026-12-14T00:00:00.000000000Z", "2026-12-15T00:00:00.000000000Z"},
	}
	for _, tt := range tests {
		got, prec, err := parseRFC3339(tt.raw)
		if err != nil {
			t.Errorf("%s: %v", tt.raw, err)
			continue
		}
		if prec != tt.wantPrec {
			t.Errorf("%s: precision = %q, want %q", tt.raw, prec, tt.wantPrec)
		}
		start, end := uncertaintyInterval(got, prec)
		if start != tt.wantStart {
			t.Errorf("%s: start = %s, want %s", tt.raw, start, tt.wantStart)
		}
		if end != tt.wantEnd {
			t.Errorf("%s: end = %s, want %s", tt.raw, end, tt.wantEnd)
		}
	}
}

// TestExtractEntitiesClosedRoles verifies D-11: extraction produces only
// the closed role/type vocabulary for each format.
func TestExtractEntitiesClosedRoles(t *testing.T) {
	roles := map[string]bool{"src_ip": true, "dst_ip": true, "host": true, "user": true, "mentioned": true}
	types := map[string]bool{"person": true, "host": true, "ip": true, "account": true}

	check := func(format string, fields map[string]string) {
		ents := extractEntities(format, fields)
		if len(ents) == 0 {
			t.Errorf("%s: expected entities", format)
		}
		for _, e := range ents {
			if !roles[e.Role] {
				t.Errorf("%s entity role %q outside closed set", format, e.Role)
			}
			if !types[e.Type] {
				t.Errorf("%s entity type %q outside closed set", format, e.Type)
			}
		}
	}
	check("csv", map[string]string{"user": "alice", "src_ip": "198.51.100.7", "client": "203.0.113.9"})
	check("jsonl", map[string]string{"user": "bob", "src_ip": "198.51.100.8", "host": "web1.example"})
}

// TestEntityHashDeterministic verifies D-11/D-12 identity: same type+name
// always hashes the same, different types never collide.
func TestEntityHashDeterministic(t *testing.T) {
	a := store.EntityRef{Type: "ip", Name: "198.51.100.7"}
	b := store.EntityRef{Type: "ip", Name: "198.51.100.7"}
	c := store.EntityRef{Type: "account", Name: "198.51.100.7"}
	h1 := store.EntityHash(a)
	h2 := store.EntityHash(b)
	h3 := store.EntityHash(c)
	if h1 != h2 {
		t.Fatal("same type+name must hash identically")
	}
	if h1 == h3 {
		t.Fatal("different types must not collide")
	}
	if len(h1) != 64 {
		t.Fatalf("hash length %d, want 64", len(h1))
	}
}

// TestUncertaintyIntervalHalfOpen verifies the interval is half-open:
// start < end for non-exact precisions (exact is a degenerate point).
func TestUncertaintyIntervalHalfOpen(t *testing.T) {
	for _, raw := range []string{"2026-12-14T12:04:05Z", "2026-12-14T12:04Z", "2026-12-14"} {
		got, prec, err := parseRFC3339(raw)
		if err != nil {
			t.Fatal(err)
		}
		start, end := uncertaintyInterval(got, prec)
		st, err1 := time.Parse(time.RFC3339, start)
		en, err2 := time.Parse(time.RFC3339, end)
		if err1 != nil || err2 != nil {
			t.Fatalf("%s: interval strings must parse: %v %v", raw, err1, err2)
		}
		if !st.Before(en) {
			t.Errorf("%s: start %s must be before end %s", raw, start, end)
		}
	}
}

// TestStoreEntitiesDedupe verifies D-12: upserting the same entity twice
// keeps one row and widens first_seen/last_seen.
func TestStoreEntitiesDedupe(t *testing.T) {
	st, err := store.Open(store.Options{Path: filepath.Join(t.TempDir(), "d.db"), Actor: "c04"})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	refs := []store.EntityRef{{Type: "ip", Name: "198.51.100.7"}}
	if err := st.UpsertEntities(nil, nil, 0, refs, "2026-12-14T12:04:05Z"); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertEntities(nil, nil, 0, refs, "2026-12-14T12:09:05Z"); err != nil {
		t.Fatal(err)
	}
	ents, err := st.ListEntitiesWithCounts(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 1 {
		t.Fatalf("expected 1 entity row after dedupe, got %d", len(ents))
	}
	if ents[0].FirstSeen != "2026-12-14T12:04:05Z" || ents[0].LastSeen != "2026-12-14T12:09:05Z" {
		t.Errorf("first/last seen not widened: %+v", ents[0])
	}
}

// TestUncertaintyIntervalUTC verifies intervals are UTC-normalized.
func TestUncertaintyIntervalUTC(t *testing.T) {
	tz := time.FixedZone("X", 3*3600)
	ts := time.Date(2026, 12, 14, 15, 4, 5, 0, tz)
	start, end := uncertaintyInterval(ts, precSecond)
	if !strings.HasSuffix(start, "Z") {
		t.Errorf("start %s must be UTC", start)
	}
	if start != "2026-12-14T12:04:05.000000000Z" || end != "2026-12-14T12:04:06.000000000Z" {
		t.Errorf("interval = [%s, %s)", start, end)
	}
}

// TestFixedWidthOrdering verifies C04 M1: fixed-width rendering makes
// lexicographic ordering of timestamp TEXT equal chronological ordering.
// RFC3339Nano trims trailing zeros, so "...:05.5Z" and "...:05Z" mix
// widths and the dot (0x2E) sorts before Z (0x5A), inverting order.
func TestFixedWidthOrdering(t *testing.T) {
	whole := time.Date(2026, 12, 14, 12, 4, 5, 0, time.UTC)
	frac := time.Date(2026, 12, 14, 12, 4, 5, 500000000, time.UTC)
	ws := renderFixedUTC(whole)
	fs := renderFixedUTC(frac)
	if len(ws) != 30 || len(fs) != 30 {
		t.Fatalf("fixed-width timestamps must be 30 chars: %q %q", ws, fs)
	}
	if ws != "2026-12-14T12:04:05.000000000Z" || fs != "2026-12-14T12:04:05.500000000Z" {
		t.Fatalf("unexpected rendering: %q %q", ws, fs)
	}
	texts := []string{fs, ws, "2026-12-14T12:04:04.999999999Z"}
	sorted := append([]string(nil), texts...)
	sort.Strings(sorted)
	if sorted[0] != "2026-12-14T12:04:04.999999999Z" || sorted[1] != ws || sorted[2] != fs {
		t.Fatalf("lexicographic order != chronological: %v", sorted)
	}
}

// TestJSONLStructuredEntities (C04 review F1): parseJSONLine must attach
// structured entities (user/src_ip roles) the way parseEndpointEvent does.
// Before the fix JSONL events carried no Entities at all — only the generic
// IPv4 scan contributed references.
func TestJSONLStructuredEntities(t *testing.T) {
	s := openStore(t)
	importFile(t, s, fixturePath("02-auth-events-jsonl/auth-events.jsonl"), nil)

	triples := entityTriples(t, s)
	for _, want := range []string{
		"user|person|Mariposa Cruz",
		"src_ip|ip|198.51.100.188",
	} {
		if !triples[want] {
			t.Errorf("JSONL structured entity missing: %s", want)
		}
	}
}

// TestCSVClientHostEntity (C04 review F2): the CSV "client" column must
// map to the closed "host" role. Before the fix fieldRole had no "client"
// key, so client hostnames were silently dropped.
func TestCSVClientHostEntity(t *testing.T) {
	s := openStore(t)
	importFile(t, s, fixturePath("01-vpn-login-csv/vpn-login.csv"), nil)

	triples := entityTriples(t, s)
	if !triples["host|host|client-19.meridianvale.invalid"] {
		t.Error("CSV client hostname entity missing: host|host|client-19.meridianvale.invalid")
	}
}

// entityTriples collects the (role|type|name) triples linked to live events.
func entityTriples(t *testing.T, s *store.Store) map[string]bool {
	t.Helper()
	evs, err := s.ListEvents(store.EventFilter{Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, ev := range evs {
		links, err := s.ListEventEntities(ev.ID)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range links {
			out[l.Role+"|"+l.Type+"|"+l.Name] = true
		}
	}
	return out
}
