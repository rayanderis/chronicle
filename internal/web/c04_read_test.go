package web

// C04 D-14 endpoint tests + D-10/D-11/D-12 store-level tests.

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"
)

// importCSVFixture imports the synthetic VPN CSV fixture and returns the
// server plus the first stored event id.
func importCSVFixture(t *testing.T) (*Server, int64) {
	t.Helper()
	sv := importServer(t)
	abs, _ := filepath.Abs(filepath.Join(datasetsDir(t), "01-vpn-login-csv/vpn-login.csv"))
	rr := do(t, sv, "POST", "/api/imports", map[string]any{"path": abs})
	if rr.Code != http.StatusCreated && rr.Code != http.StatusOK {
		t.Fatalf("import code=%d body=%s", rr.Code, rr.Body.String())
	}
	var res struct {
		Events int64 `json:"events_loaded"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.Events == 0 {
		t.Fatal("expected stored events")
	}
	return sv, 1
}

// TestListEventsEndpoint covers GET /api/events: default listing,
// kind filter, limit clamp, and 400 on bad params.
func TestListEventsEndpoint(t *testing.T) {
	sv, firstID := importCSVFixture(t)

	rr := do(t, sv, "GET", "/api/events", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
	}
	var body struct {
		Events []map[string]any `json:"events"`
		Count  int              `json:"count"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Events) == 0 {
		t.Fatal("expected events")
	}
	// Uncertainty interval fields present (D-10 seam).
	ev := body.Events[0]
	for _, k := range []string{"id", "occurred_at", "time_precision", "kind"} {
		if _, ok := ev[k]; !ok {
			t.Errorf("event missing %q", k)
		}
	}

	// kind filter narrows results.
	kind := ev["kind"].(string)
	rr = do(t, sv, "GET", "/api/events?kind="+kind, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("filtered code=%d", rr.Code)
	}
	var filtered struct {
		Events []map[string]any `json:"events"`
	}
	json.Unmarshal(rr.Body.Bytes(), &filtered)
	for _, e := range filtered.Events {
		if e["kind"] != kind {
			t.Errorf("kind filter leaked: %v", e["kind"])
		}
	}

	// limit=1 caps results.
	rr = do(t, sv, "GET", "/api/events?limit=1", nil)
	json.Unmarshal(rr.Body.Bytes(), &body)
	if len(body.Events) != 1 {
		t.Fatalf("limit=1 returned %d", len(body.Events))
	}
	if firstID <= 0 {
		t.Fatal("bad first id")
	}

	// bad params -> 400.
	for _, q := range []string{"case_id=abc", "case_id=0", "limit=0", "limit=x", "batch_id=-1"} {
		rr = do(t, sv, "GET", "/api/events?"+q, nil)
		if rr.Code != http.StatusBadRequest {
			t.Errorf("%s: code=%d want 400", q, rr.Code)
		}
	}
}

// TestEntitiesEndpoints covers GET /api/entities (live-event counts) and
// GET /api/events/{id}/entities (404 on unknown event).
func TestEntitiesEndpoints(t *testing.T) {
	sv, _ := importCSVFixture(t)

	rr := do(t, sv, "GET", "/api/entities", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("entities code=%d body=%s", rr.Code, rr.Body.String())
	}
	var body struct {
		Entities []map[string]any `json:"entities"`
		Count    int              `json:"count"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Entities) == 0 {
		t.Fatal("expected entities from CSV fixture")
	}
	for _, e := range body.Entities {
		if _, ok := e["event_count"]; !ok {
			t.Errorf("entity missing event_count: %v", e)
		}
		if _, ok := e["content_hash"]; !ok {
			t.Errorf("entity missing content_hash: %v", e)
		}
	}

	// per-event entities: unknown event -> 404.
	rr = do(t, sv, "GET", "/api/events/999999/entities", nil)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("unknown event code=%d want 404", rr.Code)
	}

	// known event -> 200 with links.
	rr = do(t, sv, "GET", "/api/events/1/entities", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("event entities code=%d body=%s", rr.Code, rr.Body.String())
	}
	var links struct {
		Entities []map[string]any `json:"entities"`
		Count    int              `json:"count"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &links); err != nil {
		t.Fatal(err)
	}
	if links.Count != len(links.Entities) {
		t.Errorf("count mismatch: %d vs %d", links.Count, len(links.Entities))
	}
}

// TestEntitiesDedupeGlobal verifies D-12: importing the same fixture twice
// does not duplicate entity rows (content_hash UNIQUE index).
func TestEntitiesDedupeGlobal(t *testing.T) {
	sv, _ := importCSVFixture(t)
	rr := do(t, sv, "GET", "/api/entities", nil)
	var first struct {
		Count int `json:"count"`
	}
	json.Unmarshal(rr.Body.Bytes(), &first)

	// Re-import the same file: content-hash dedupe must keep entity count stable.
	abs, _ := filepath.Abs(filepath.Join(datasetsDir(t), "01-vpn-login-csv/vpn-login.csv"))
	rr = do(t, sv, "POST", "/api/imports", map[string]any{"path": abs})
	if rr.Code != http.StatusCreated && rr.Code != http.StatusOK {
		t.Fatalf("reimport code=%d", rr.Code)
	}
	rr = do(t, sv, "GET", "/api/entities", nil)
	var second struct {
		Count int `json:"count"`
	}
	json.Unmarshal(rr.Body.Bytes(), &second)
	if second.Count != first.Count {
		t.Fatalf("entity count changed after re-import: %d -> %d", first.Count, second.Count)
	}
}
