package web

// C03 route tests: the import API, idempotent re-import, error mapping and
// the plan §4 case-association flow. Counts are derived from the fixture
// files themselves (C09), not from importer output.

import (
	"net/http"
	"path/filepath"
	"testing"

	"chronicle/internal/store"
)

func datasetsDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join("..", "..", "fixtures", "datasets")
	if _, err := filepath.Abs(dir); err != nil {
		t.Fatal(err)
	}
	return dir
}

func importServer(t *testing.T) *Server {
	t.Helper()
	sv, _ := newTestServer(t, false)
	sv.SetEvidenceDir(t.TempDir())
	return sv
}

func num(m map[string]any, key string) int64 {
	f, ok := m[key].(float64)
	if !ok {
		return -1
	}
	return int64(f)
}

func TestImportRouteAllFormats(t *testing.T) {
	sv := importServer(t)
	cases := []struct {
		file string
		want int64
	}{
		{"01-vpn-login-csv/vpn-login.csv", 120},
		{"02-auth-events-jsonl/auth-events.jsonl", 100},
		{"03-endpoint-events-json/endpoint-events.json", 90},
		{"04-siem-export-xml/siem-export.xml", 80},
		{"05-syslog-rfc5424/syslog.log", 70},
		{"06-authlog-classic/auth.log", 80},
		{"07-firewall-kernel-log/firewall-kernel.log", 75},
		{"08-web-access-combined/web-access.log", 85},
		{"09-tz-offset-mixed/tz-offset-mixed.jsonl", 60},
		{"10-malformed-boundary/malformed-boundary.csv", 42},
	}
	for _, tc := range cases {
		abs, err := filepath.Abs(filepath.Join(datasetsDir(t), tc.file))
		if err != nil {
			t.Fatal(err)
		}
		rr := do(t, sv, "POST", "/api/imports", map[string]any{"path": abs})
		if rr.Code != http.StatusCreated {
			t.Fatalf("%s: code=%d body=%s", tc.file, rr.Code, rr.Body.String())
		}
		m := decodeBody(t, rr)
		if got := num(m, "events_loaded"); got != tc.want {
			t.Fatalf("%s: events_loaded=%d want %d", tc.file, got, tc.want)
		}
	}
}

func TestImportRouteMalformedQuarantine(t *testing.T) {
	sv := importServer(t)
	abs, err := filepath.Abs(filepath.Join(datasetsDir(t), "10-malformed-boundary/malformed-boundary.csv"))
	if err != nil {
		t.Fatal(err)
	}
	rr := do(t, sv, "POST", "/api/imports", map[string]any{"path": abs})
	if rr.Code != http.StatusCreated {
		t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
	}
	m := decodeBody(t, rr)
	if got := num(m, "events_loaded"); got != 42 {
		t.Fatalf("events_loaded=%d want 42", got)
	}
	if got := num(m, "duplicates_skipped"); got != 3 {
		t.Fatalf("duplicates_skipped=%d want 3", got)
	}
	if got := num(m, "quarantined"); got != 1 {
		t.Fatalf("quarantined=%d want 1", got)
	}
}

func TestImportRouteReimportIdempotent(t *testing.T) {
	sv := importServer(t)
	abs, err := filepath.Abs(filepath.Join(datasetsDir(t), "02-auth-events-jsonl/auth-events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	rr := do(t, sv, "POST", "/api/imports", map[string]any{"path": abs})
	if rr.Code != http.StatusCreated {
		t.Fatalf("first import code=%d", rr.Code)
	}
	first := num(decodeBody(t, rr), "batch_id")
	rr = do(t, sv, "POST", "/api/imports", map[string]any{"path": abs})
	if rr.Code != http.StatusOK {
		t.Fatalf("reimport code=%d body=%s", rr.Code, rr.Body.String())
	}
	m := decodeBody(t, rr)
	if reused, _ := m["reused"].(bool); !reused {
		t.Fatalf("expected reused=true, got %v", m["reused"])
	}
	if num(m, "batch_id") != first {
		t.Fatalf("reimport changed batch id")
	}
	if num(m, "events_loaded") != 0 {
		t.Fatalf("reimport loaded %d events, want 0", num(m, "events_loaded"))
	}
}

func TestImportRouteErrors(t *testing.T) {
	sv := importServer(t)
	// Missing path -> 400.
	rr := do(t, sv, "POST", "/api/imports", map[string]any{"path": "  "})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("empty path code=%d", rr.Code)
	}
	// Nonexistent file -> 404.
	rr = do(t, sv, "POST", "/api/imports", map[string]any{"path": filepath.Join(t.TempDir(), "nope.csv")})
	if rr.Code != http.StatusNotFound {
		t.Fatalf("missing file code=%d", rr.Code)
	}
	// Read-only store -> 405 on the mutating verb.
	roPath := filepath.Join(t.TempDir(), "ro.db")
	newTestServerAt(t, roPath, false) // create + migrate, then reopen read-only
	ro, _ := newTestServerAt(t, roPath, true)
	ro.SetEvidenceDir(t.TempDir())
	abs, err := filepath.Abs(filepath.Join(datasetsDir(t), "05-syslog-rfc5424/syslog.log"))
	if err != nil {
		t.Fatal(err)
	}
	rr = do(t, ro, "POST", "/api/imports", map[string]any{"path": abs})
	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("RO import code=%d", rr.Code)
	}
}

func TestImportRouteListAndGet(t *testing.T) {
	sv := importServer(t)
	abs, err := filepath.Abs(filepath.Join(datasetsDir(t), "01-vpn-login-csv/vpn-login.csv"))
	if err != nil {
		t.Fatal(err)
	}
	rr := do(t, sv, "POST", "/api/imports", map[string]any{"path": abs})
	m := decodeBody(t, rr)
	batchID := int64(num(m, "batch_id"))
	rr = do(t, sv, "GET", "/api/imports", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("list code=%d", rr.Code)
	}
	batches := decodeBody(t, rr)["batches"].([]any)
	if len(batches) != 1 {
		t.Fatalf("batches=%d want 1", len(batches))
	}
	rr = do(t, sv, "GET", "/api/imports/running", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("running code=%d", rr.Code)
	}
	running := decodeBody(t, rr)["batches"].([]any)
	if len(running) != 0 {
		t.Fatalf("running batches=%d want 0 (completed import)", len(running))
	}
	rr = do(t, sv, "GET", "/api/imports/"+itoa(batchID), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("get batch code=%d", rr.Code)
	}
	if formatOf(decodeBody(t, rr)) != "csv" {
		t.Fatalf("unexpected batch format")
	}
	rr = do(t, sv, "GET", "/api/imports/999999", nil)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("missing batch code=%d", rr.Code)
	}
}

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func formatOf(m map[string]any) string {
	s, _ := m["format"].(string)
	return s
}

func TestAssociateRoute(t *testing.T) {
	path := filepath.Join(t.TempDir(), "assoc.db")
	sv, _ := newTestServerAt(t, path, false)
	sv.SetEvidenceDir(t.TempDir())
	// Create a case.
	rr := do(t, sv, "POST", "/api/cases", map[string]any{"title": "C03 assoc test", "summary": "synthetic"})
	if rr.Code != http.StatusCreated && rr.Code != http.StatusOK {
		t.Fatalf("create case code=%d body=%s", rr.Code, rr.Body.String())
	}
	caseID := int64(num(decodeBody(t, rr)["case"].(map[string]any), "id"))
	if caseID <= 0 {
		t.Fatalf("case id missing from response: %s", rr.Body.String())
	}
	// Import an unassociated batch, then associate it by batch id.
	abs, err := filepath.Abs(filepath.Join(datasetsDir(t), "02-auth-events-jsonl/auth-events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	rr = do(t, sv, "POST", "/api/imports", map[string]any{"path": abs})
	batchID := int64(num(decodeBody(t, rr), "batch_id"))
	rr = do(t, sv, "POST", "/api/cases/"+itoa(caseID)+"/associate",
		map[string]any{"batch_ids": []int64{batchID}})
	if rr.Code != http.StatusOK {
		t.Fatalf("associate code=%d body=%s", rr.Code, rr.Body.String())
	}
	if got := num(decodeBody(t, rr), "events_updated"); got != 100 {
		t.Fatalf("events_updated=%d want 100", got)
	}
	// Verify against an independent read-only handle on the same DB.
	ro, err := store.Open(store.Options{Path: path, ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	n, err := ro.CountEventsByCase(caseID)
	ro.Close()
	if err != nil {
		t.Fatal(err)
	}
	if n != 100 {
		t.Fatalf("CountEventsByCase=%d want 100", n)
	}
	// Time-range association on a fresh case updates the same 100 events
	// (all 02 timestamps fall on 2026-12-14, verified from the fixture).
	rr = do(t, sv, "POST", "/api/cases", map[string]any{"title": "range case"})
	caseID2 := int64(num(decodeBody(t, rr)["case"].(map[string]any), "id"))
	rr = do(t, sv, "POST", "/api/cases/"+itoa(caseID2)+"/associate",
		map[string]any{"time_start": "2026-12-14T00:00:00Z", "time_end": "2026-12-14T23:59:59Z"})
	if rr.Code != http.StatusOK {
		t.Fatalf("range associate code=%d body=%s", rr.Code, rr.Body.String())
	}
	if got := num(decodeBody(t, rr), "events_updated"); got != 0 {
		t.Fatalf("range events_updated=%d want 0 (events already associated)", got)
	}
	// Missing body -> 400; unknown case -> 404.
	rr = do(t, sv, "POST", "/api/cases/"+itoa(caseID)+"/associate", map[string]any{})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("empty associate code=%d", rr.Code)
	}
	rr = do(t, sv, "POST", "/api/cases/999999/associate", map[string]any{"batch_ids": []int64{batchID}})
	if rr.Code != http.StatusNotFound {
		t.Fatalf("unknown case code=%d", rr.Code)
	}
}

func TestAssociateTimeRangeRoute(t *testing.T) {
	path := filepath.Join(t.TempDir(), "range.db")
	sv, _ := newTestServerAt(t, path, false)
	sv.SetEvidenceDir(t.TempDir())
	rr := do(t, sv, "POST", "/api/cases", map[string]any{"title": "range target"})
	caseID := int64(num(decodeBody(t, rr)["case"].(map[string]any), "id"))
	abs, err := filepath.Abs(filepath.Join(datasetsDir(t), "05-syslog-rfc5424/syslog.log"))
	if err != nil {
		t.Fatal(err)
	}
	rr = do(t, sv, "POST", "/api/imports", map[string]any{"path": abs})
	if rr.Code != http.StatusCreated {
		t.Fatalf("import code=%d", rr.Code)
	}
	// All 05 timestamps fall on 2026-12-14 (verified from the fixture).
	rr = do(t, sv, "POST", "/api/cases/"+itoa(caseID)+"/associate",
		map[string]any{"time_start": "2026-12-14T00:00:00Z", "time_end": "2026-12-14T23:59:59Z"})
	if rr.Code != http.StatusOK {
		t.Fatalf("range associate code=%d body=%s", rr.Code, rr.Body.String())
	}
	if got := num(decodeBody(t, rr), "events_updated"); got != 70 {
		t.Fatalf("events_updated=%d want 70", got)
	}
	// Bad range -> 400.
	rr = do(t, sv, "POST", "/api/cases/"+itoa(caseID)+"/associate",
		map[string]any{"time_start": "not-a-date", "time_end": "2026-12-14T23:59:59Z"})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("bad range code=%d", rr.Code)
	}
}
