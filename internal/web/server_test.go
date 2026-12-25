package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"chronicle/internal/store"
)

func newTestServer(t *testing.T, readOnly bool) (*Server, string) {
	t.Helper()
	return newTestServerAt(t, filepath.Join(t.TempDir(), "e2e.db"), readOnly)
}

func newTestServerAt(t *testing.T, path string, readOnly bool) (*Server, string) {
	t.Helper()
	st, err := store.Open(store.Options{
		Path:     path,
		ReadOnly: readOnly,
		Actor:    "test-actor",
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	sv, err := New(st)
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	return sv, ""
}

func do(t *testing.T, sv *Server, method, target string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode body: %v", err)
		}
	}
	req := httptest.NewRequest(method, target, &buf)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rr := httptest.NewRecorder()
	sv.Handler().ServeHTTP(rr, req)
	return rr
}

func decodeBody(t *testing.T, rr *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &m); err != nil {
		t.Fatalf("decode response %q: %v", rr.Body.String(), err)
	}
	return m
}

func TestHealthz(t *testing.T) {
	sv, _ := newTestServer(t, false)
	rr := do(t, sv, "GET", "/api/healthz", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("code = %d", rr.Code)
	}
	m := decodeBody(t, rr)
	if m["status"] != "ok" || m["read_only"] != false {
		t.Fatalf("body = %v", m)
	}
	if !strings.HasPrefix(m["sqlite"].(string), "3.") {
		t.Fatalf("sqlite version missing: %v", m["sqlite"])
	}
}

func TestCaseCRUDViaAPI(t *testing.T) {
	sv, _ := newTestServer(t, false)

	// Create.
	rr := do(t, sv, "POST", "/api/cases", map[string]any{
		"title": "Operation Nightfall", "summary": "synthetic probe",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create code = %d body=%s", rr.Code, rr.Body.String())
	}
	if loc := rr.Header().Get("Location"); loc == "" {
		t.Fatal("missing Location header")
	}
	c := decodeBody(t, rr)["case"].(map[string]any)
	id := int64(c["id"].(float64))
	if id != 1 {
		t.Fatalf("first case id = %v", c["id"])
	}
	if c["status"] != "open" {
		t.Fatalf("status = %v", c["status"])
	}

	// List.
	rr = do(t, sv, "GET", "/api/cases", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("list code = %d", rr.Code)
	}
	cases := decodeBody(t, rr)["cases"].([]any)
	if len(cases) != 1 {
		t.Fatalf("cases = %v", cases)
	}

	// Get.
	rr = do(t, sv, "GET", "/api/cases/1", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("get code = %d", rr.Code)
	}

	// Patch: title + close.
	rr = do(t, sv, "PATCH", "/api/cases/1", map[string]any{
		"title": "Operation Nightfall II", "status": "closed",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("patch code = %d body=%s", rr.Code, rr.Body.String())
	}
	c = decodeBody(t, rr)["case"].(map[string]any)
	if c["title"] != "Operation Nightfall II" || c["status"] != "closed" || c["closed_at"] == nil {
		t.Fatalf("patched case = %v", c)
	}

	// Invalid status → 400.
	rr = do(t, sv, "PATCH", "/api/cases/1", map[string]any{"status": "bogus"})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("bogus status code = %d", rr.Code)
	}

	// Empty title → 400.
	rr = do(t, sv, "POST", "/api/cases", map[string]any{"title": "   "})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("empty title code = %d", rr.Code)
	}

	// Malformed JSON → 400.
	req := httptest.NewRequest("POST", "/api/cases", strings.NewReader("{not json"))
	rr = httptest.NewRecorder()
	sv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("malformed json code = %d", rr.Code)
	}

	// Bad id → 400.
	rr = do(t, sv, "GET", "/api/cases/abc", nil)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("bad id code = %d", rr.Code)
	}

	// Delete → 204, then 404 (tombstone hidden by default).
	rr = do(t, sv, "DELETE", "/api/cases/1", nil)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("delete code = %d", rr.Code)
	}
	rr = do(t, sv, "GET", "/api/cases/1", nil)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("get after delete code = %d", rr.Code)
	}
	rr = do(t, sv, "DELETE", "/api/cases/1", nil)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("double delete code = %d", rr.Code)
	}

	// Audit trail recorded every mutation.
	rr = do(t, sv, "GET", "/api/audit?limit=100", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("audit code = %d", rr.Code)
	}
	entries := decodeBody(t, rr)["entries"].([]any)
	actions := map[string]int{}
	for _, e := range entries {
		em := e.(map[string]any)
		actions[em["action"].(string)]++
		if em["actor"] != "test-actor" {
			t.Fatalf("audit actor = %v", em["actor"])
		}
	}
	for _, want := range []string{"case.create", "case.update", "case.delete"} {
		if actions[want] == 0 {
			t.Fatalf("audit missing %s: %v", want, actions)
		}
	}
}

func TestNoteCRUDViaAPI(t *testing.T) {
	sv, _ := newTestServer(t, false)
	do(t, sv, "POST", "/api/cases", map[string]any{"title": "case one"})

	rr := do(t, sv, "POST", "/api/cases/1/notes", map[string]any{
		"author": "analyst", "body": "first observation",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("note create code = %d body=%s", rr.Code, rr.Body.String())
	}
	if loc := rr.Header().Get("Location"); !strings.HasSuffix(loc, "/notes/1") {
		t.Fatalf("note Location = %q", loc)
	}

	rr = do(t, sv, "GET", "/api/cases/1/notes", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("note list code = %d", rr.Code)
	}
	notes := decodeBody(t, rr)["notes"].([]any)
	if len(notes) != 1 {
		t.Fatalf("notes = %v", notes)
	}

	// Edit.
	rr = do(t, sv, "PATCH", "/api/cases/1/notes/1", map[string]any{"body": "edited observation"})
	if rr.Code != http.StatusOK {
		t.Fatalf("note patch code = %d body=%s", rr.Code, rr.Body.String())
	}
	n := decodeBody(t, rr)["note"].(map[string]any)
	if n["body"] != "edited observation" || n["edited_at"] == nil {
		t.Fatalf("patched note = %v", n)
	}

	// Note of another case → 404 on the scoped route.
	do(t, sv, "POST", "/api/cases", map[string]any{"title": "case two"})
	rr = do(t, sv, "PATCH", "/api/cases/2/notes/1", map[string]any{"body": "wrong case"})
	if rr.Code != http.StatusNotFound {
		t.Fatalf("cross-case patch code = %d", rr.Code)
	}
	rr = do(t, sv, "DELETE", "/api/cases/2/notes/1", nil)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("cross-case delete code = %d", rr.Code)
	}

	// Notes on a missing case → 404.
	rr = do(t, sv, "GET", "/api/cases/99/notes", nil)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("notes of missing case code = %d", rr.Code)
	}

	// Delete note → 204; soft-deleted note hidden from list.
	rr = do(t, sv, "DELETE", "/api/cases/1/notes/1", nil)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("note delete code = %d", rr.Code)
	}
	rr = do(t, sv, "GET", "/api/cases/1/notes", nil)
	notes = decodeBody(t, rr)["notes"].([]any)
	if len(notes) != 0 {
		t.Fatalf("notes after delete = %v", notes)
	}
}

func TestReadOnlyModeReturns405(t *testing.T) {
	// Create a database with content, then reopen the same file read-only.
	path := filepath.Join(t.TempDir(), "frozen.db")
	sv, _ := newTestServerAt(t, path, false)
	if rr := do(t, sv, "POST", "/api/cases", map[string]any{"title": "frozen case"}); rr.Code != http.StatusCreated {
		t.Fatalf("seed case code = %d", rr.Code)
	}
	if rr := do(t, sv, "POST", "/api/cases/1/notes", map[string]any{"body": "frozen note"}); rr.Code != http.StatusCreated {
		t.Fatalf("seed note code = %d", rr.Code)
	}

	roSv, _ := newTestServerAt(t, path, true)

	// Every mutating API method must be rejected with 405 + Allow header.
	for _, m := range []string{http.MethodPost, http.MethodPatch, http.MethodDelete, http.MethodPut} {
		target := "/api/cases"
		if m == http.MethodPatch || m == http.MethodDelete {
			target = "/api/cases/1"
		}
		rr := do(t, roSv, m, target, map[string]any{"title": "x", "body": "y", "status": "open"})
		if rr.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s %s code = %d body=%s", m, target, rr.Code, rr.Body.String())
		}
		if allow := rr.Header().Get("Allow"); !strings.Contains(allow, "GET") {
			t.Fatalf("%s %s Allow header = %q", m, target, allow)
		}
	}

	// Reads still work in read-only mode.
	if rr := do(t, roSv, "GET", "/api/cases", nil); rr.Code != http.StatusOK {
		t.Fatalf("ro list code = %d", rr.Code)
	}
	if rr := do(t, roSv, "GET", "/api/cases/1/notes", nil); rr.Code != http.StatusOK {
		t.Fatalf("ro notes code = %d", rr.Code)
	}
	if rr := do(t, roSv, "GET", "/api/healthz", nil); rr.Code != http.StatusOK {
		t.Fatalf("ro healthz code = %d", rr.Code)
	} else if decodeBody(t, rr)["read_only"] != true {
		t.Fatal("healthz read_only not true")
	}

	// UI renders the banner and suppresses write forms.
	rr := do(t, roSv, "GET", "/", nil)
	body := rr.Body.String()
	if rr.Code != http.StatusOK || !strings.Contains(body, "Read-only mode") {
		t.Fatalf("ro index: code=%d body=%.200s", rr.Code, body)
	}
	if strings.Contains(body, `id="new-case"`) {
		t.Fatal("ro index still renders create form")
	}
	rr = do(t, roSv, "GET", "/cases/1", nil)
	body = rr.Body.String()
	if rr.Code != http.StatusOK || !strings.Contains(body, "Read-only mode") {
		t.Fatalf("ro case page: code=%d body=%.200s", rr.Code, body)
	}
	if strings.Contains(body, `id="new-note"`) || strings.Contains(body, "data-del-note") {
		t.Fatal("ro case page still renders write controls")
	}
}

func TestUIPages(t *testing.T) {
	sv, _ := newTestServer(t, false)
	do(t, sv, "POST", "/api/cases", map[string]any{"title": "visible case"})
	do(t, sv, "POST", "/api/cases/1/notes", map[string]any{"author": "a", "body": "visible note"})

	rr := do(t, sv, "GET", "/", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("index code = %d", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "visible case") {
		t.Fatal("index missing case title")
	}
	if !strings.Contains(rr.Body.String(), `id="new-case"`) {
		t.Fatal("rw index missing create form")
	}

	rr = do(t, sv, "GET", "/cases/1", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("case page code = %d", rr.Code)
	}
	body := rr.Body.String()
	if !strings.Contains(body, "visible note") || !strings.Contains(body, "create") {
		t.Fatalf("case page missing content: %.200s", body)
	}

	rr = do(t, sv, "GET", "/static/app.js", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("app.js code = %d", rr.Code)
	}
	if ct := rr.Header().Get("Content-Type"); !strings.Contains(ct, "javascript") {
		t.Fatalf("app.js content-type = %q", ct)
	}

}

func TestAuditLimitZeroRejected(t *testing.T) {
	sv, _ := newTestServer(t, false)
	rr := do(t, sv, "GET", "/api/audit?limit=0", nil)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("limit=0 -> %d, want 400", rr.Code)
	}
}

func TestTrailingJSONRejected(t *testing.T) {
	sv, _ := newTestServer(t, false)
	for _, body := range []string{`{"title":"x"} junk`, `{"title":"x"} {"title":"y"}`} {
		req := httptest.NewRequest("POST", "/api/cases", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		sv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("body %q -> %d, want 400", body, rr.Code)
		}
	}
}
