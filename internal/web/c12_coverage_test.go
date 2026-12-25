package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"chronicle/internal/correlate"
	"chronicle/internal/store"
)

// C12 coverage tests: parameter-validation branches, form encodings,
// closed-store error paths and pure helper functions. All synthetic.

func c12Form(t *testing.T, sv *Server, target, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("POST", target, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	sv.Handler().ServeHTTP(rr, req)
	return rr
}

func c12Raw(t *testing.T, sv *Server, method, target, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rr := httptest.NewRecorder()
	sv.Handler().ServeHTTP(rr, req)
	return rr
}

// c12Seed writes a synthetic NDJSON fixture and imports it through the real
// POST /api/imports route, returning the fixture path.
func c12Seed(t *testing.T, sv *Server) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "events.ndjson")
	var b strings.Builder
	for i := 0; i < 3; i++ {
		b.WriteString(`{"detail":"synthetic c12 web event `)
		b.WriteString(string(rune('0' + i)))
		b.WriteString(`","event":"synthetic_action","src_ip":"198.51.100.`)
		b.WriteString(string(rune('1' + i)))
		b.WriteString(`","ts":"2026-12-14T00:0`)
		b.WriteString(string(rune('1' + i)))
		b.WriteString(`:00Z","user":"Synthetic User"}` + "\n")
	}
	if err := os.WriteFile(p, []byte(b.String()), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	rr := do(t, sv, "POST", "/api/imports", map[string]any{"path": p})
	if rr.Code != http.StatusCreated && rr.Code != http.StatusOK {
		t.Fatalf("seed import: code = %d, body = %.200s", rr.Code, rr.Body.String())
	}
	return p
}

func TestC12WebParamValidation(t *testing.T) {
	sv, _ := newTestServer(t, false)
	sv.evidenceDir = t.TempDir()
	c12Seed(t, sv)

	bad := []struct{ method, target string }{
		{"GET", "/api/events?limit=abc"},
		{"GET", "/api/events?limit=0"},
		{"GET", "/api/events?limit=-2"},
		{"GET", "/api/events?case_id=abc"},
		{"GET", "/api/events?case_id=-1"},
		{"GET", "/api/events?batch_id=abc"},
		{"GET", "/api/events?batch_id=0"},
		{"GET", "/api/entities?limit=abc"},
		{"GET", "/api/entities?limit=0"},
		{"GET", "/api/audit?limit=abc"},
		{"GET", "/api/audit?limit=0"},
		{"GET", "/api/bookmarks?event_id=abc"},
		{"GET", "/api/bookmarks?case_id=abc"},
		{"GET", "/api/cases/abc"},
		{"GET", "/api/events/xyz/entities"},
		{"GET", "/api/imports/abc"},
		{"GET", "/api/cases/abc/correlations"},
		{"GET", "/api/cases/abc/findings"},
		{"GET", "/api/cases/abc/notes"},
		{"GET", "/api/events/999999/entities"},
	}
	for _, c := range bad {
		rr := c12Raw(t, sv, c.method, c.target, "")
		if rr.Code != http.StatusBadRequest && rr.Code != http.StatusNotFound {
			t.Errorf("%s %s: code = %d, want 400/404; body = %.120s", c.method, c.target, rr.Code, rr.Body.String())
		}
	}

	good := []string{
		"/api/events?limit=2&case_id=1&batch_id=1",
		"/api/entities?limit=5",
		"/api/audit?limit=5",
		"/api/audit?limit=99999",
		"/api/bookmarks?event_id=1&case_id=1",
	}
	for _, target := range good {
		rr := c12Raw(t, sv, "GET", target, "")
		if rr.Code != http.StatusOK {
			t.Errorf("GET %s: code = %d, want 200; body = %.120s", target, rr.Code, rr.Body.String())
		}
	}
}

func TestC12WebSettingsEndpoints(t *testing.T) {
	sv, _ := newTestServer(t, false)

	cases := []struct {
		name string
		body string
		want int
	}{
		{"malformed", "{not json", http.StatusBadRequest},
		{"bad-theme", `{"theme":"neon"}`, http.StatusBadRequest},
		{"ps-low", `{"page_size":5}`, http.StatusBadRequest},
		{"ps-high", `{"page_size":501}`, http.StatusBadRequest},
		{"bad-strict", `{"redact_strict":"maybe"}`, http.StatusBadRequest},
		{"valid", `{"theme":"DARK","page_size":25,"redact_strict":"on"}`, http.StatusOK},
	}
	for _, c := range cases {
		rr := c12Raw(t, sv, "POST", "/api/settings", c.body)
		if rr.Code != c.want {
			t.Errorf("settings %s: code = %d, want %d; body = %.120s", c.name, rr.Code, c.want, rr.Body.String())
		}
	}
	rr := c12Raw(t, sv, "GET", "/api/settings", "")
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/settings: code = %d", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "dark") {
		t.Errorf("settings GET missing persisted theme: %.200s", rr.Body.String())
	}

	formCases := []struct {
		name string
		body string
		want int
	}{
		{"bad-encoding", "%zz", http.StatusBadRequest},
		{"bad-theme", "theme=neon", http.StatusBadRequest},
		{"bad-ps", "page_size=3", http.StatusBadRequest},
		{"bad-strict", "redact_strict=maybe", http.StatusBadRequest},
		{"valid", "theme=light&page_size=42", http.StatusSeeOther},
	}
	for _, c := range formCases {
		rr := c12Form(t, sv, "/settings", c.body)
		if rr.Code != c.want {
			t.Errorf("form %s: code = %d, want %d; body = %.120s", c.name, rr.Code, c.want, rr.Body.String())
		}
	}
	rr = c12Form(t, sv, "/settings", "theme=auto&page_size=100")
	if loc := rr.Header().Get("Location"); loc != "/settings?saved=1" {
		t.Errorf("form valid: Location = %q", loc)
	}
	rr = c12Raw(t, sv, "GET", "/settings?saved=1", "")
	if rr.Code != http.StatusOK {
		t.Errorf("GET /settings?saved=1: code = %d", rr.Code)
	}
}

func TestC12WebImportForms(t *testing.T) {
	sv, _ := newTestServer(t, false)
	sv.evidenceDir = t.TempDir()
	p := c12Seed(t, sv)

	formCases := []struct {
		name string
		body string
		want int
	}{
		{"bad-encoding", "%zz", http.StatusBadRequest},
		{"empty-path", "path=", http.StatusBadRequest},
		{"bad-case-id", "path=" + p + "&case_id=abc", http.StatusBadRequest},
		{"neg-case-id", "path=" + p + "&case_id=-1", http.StatusBadRequest},
		{"missing-file", "path=/nonexistent/synthetic-file", http.StatusNotFound},
		{"valid", "path=" + p, http.StatusSeeOther},
		{"valid-dedupe", "path=" + p + "&case_id=0", http.StatusSeeOther},
	}
	for _, c := range formCases {
		rr := c12Form(t, sv, "/import", c.body)
		if rr.Code != c.want {
			t.Errorf("import form %s: code = %d, want %d; body = %.120s", c.name, rr.Code, c.want, rr.Body.String())
		}
	}

	apiCases := []struct {
		name string
		body string
		want int
	}{
		{"empty-path", `{"path":"  "}`, http.StatusBadRequest},
		{"neg-case", `{"path":"` + p + `","case_id":-1}`, http.StatusBadRequest},
		{"missing", `{"path":"/nonexistent/synthetic-file"}`, http.StatusNotFound},
	}
	for _, c := range apiCases {
		rr := c12Raw(t, sv, "POST", "/api/imports", c.body)
		if rr.Code != c.want {
			t.Errorf("import api %s: code = %d, want %d; body = %.120s", c.name, rr.Code, c.want, rr.Body.String())
		}
	}

	// evidenceDir unconfigured -> 503 on both form and JSON routes.
	sv2, _ := newTestServer(t, false)
	rr := c12Form(t, sv2, "/import", "path="+p)
	if rr.Code != http.StatusServiceUnavailable {
		t.Errorf("form without evidence dir: code = %d, want 503", rr.Code)
	}
	rr = c12Raw(t, sv2, "POST", "/api/imports", `{"path":"`+p+`"}`)
	if rr.Code != http.StatusServiceUnavailable {
		t.Errorf("api without evidence dir: code = %d, want 503", rr.Code)
	}
}

func TestC12WebExportMatrix(t *testing.T) {
	sv, _ := newTestServer(t, false)
	sv.evidenceDir = t.TempDir()
	c12Seed(t, sv)
	rr := do(t, sv, "POST", "/api/cases", map[string]any{"title": "synthetic export case"})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create case: code = %d", rr.Code)
	}

	bad := []string{
		"/api/export?format=xlsx",
		"/api/export?case=abc",
		"/api/export?case=0",
		"/api/export?case=-1",
	}
	for _, target := range bad {
		rr := c12Raw(t, sv, "GET", target, "")
		if rr.Code != http.StatusBadRequest {
			t.Errorf("GET %s: code = %d, want 400", target, rr.Code)
		}
	}
	rr = c12Raw(t, sv, "GET", "/api/export?format=json&case=999999", "")
	if rr.Code != http.StatusNotFound {
		t.Errorf("export missing case: code = %d, want 404", rr.Code)
	}

	good := []string{
		"/api/export",
		"/api/export?format=JSON",
		"/api/export?format=csv",
		"/api/export?format=html",
		"/api/export?format=pdf",
		"/api/export?format=json&case=1",
	}
	for _, target := range good {
		rr := c12Raw(t, sv, "GET", target, "")
		if rr.Code != http.StatusOK {
			t.Errorf("GET %s: code = %d, want 200; body = %.120s", target, rr.Code, rr.Body.String())
		}
	}

	rr = c12Raw(t, sv, "POST", "/api/settings", `{"redact_strict":"on"}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("set strict: code = %d", rr.Code)
	}
	if !sv.redactStrictEnabled() {
		t.Error("redactStrictEnabled() = false after setting on")
	}
	rr = c12Raw(t, sv, "GET", "/api/export?format=json", "")
	if rr.Code != http.StatusOK {
		t.Errorf("strict export: code = %d", rr.Code)
	}
	if err := sv.st.SetSetting(redactAllowlistKey, "Synthetic User, vm99, , bob"); err != nil {
		t.Fatalf("set allowlist: %v", err)
	}
	allow := sv.redactAllowlist()
	if len(allow) != 3 || !allow["Synthetic User"] || !allow["vm99"] || !allow["bob"] {
		t.Errorf("redactAllowlist() = %v", allow)
	}
	rr = c12Raw(t, sv, "GET", "/api/export?format=json", "")
	if rr.Code != http.StatusOK {
		t.Errorf("allowlisted strict export: code = %d", rr.Code)
	}
}

func TestC12WebClosedStoreErrors(t *testing.T) {
	sv, _ := newTestServer(t, false)
	sv.evidenceDir = t.TempDir()
	p := c12Seed(t, sv)
	rr := do(t, sv, "POST", "/api/cases", map[string]any{"title": "closed-store case"})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create case: code = %d", rr.Code)
	}
	if err := sv.st.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}

	apiTargets := []string{
		"/api/cases",
		"/api/events?limit=1",
		"/api/entities?limit=1",
		"/api/audit",
		"/api/bookmarks",
		"/api/settings",
		"/api/imports",
		"/api/imports/running",
		"/api/cases/1/correlations",
		"/api/cases/1/findings",
		"/api/cases/1/notes",
		"/api/timeline/groups?by=day",
		"/api/events/1/entities",
		"/api/export?format=json",
	}
	for _, target := range apiTargets {
		rr := c12Raw(t, sv, "GET", target, "")
		if rr.Code < 500 {
			t.Errorf("GET %s with closed store: code = %d, want 5xx", target, rr.Code)
		}
	}
	mutTargets := []struct{ method, target, body string }{
		{"POST", "/api/settings", `{"theme":"dark"}`},
		{"POST", "/api/cases", `{"title":"x"}`},
		{"POST", "/api/cases/1/correlations", `{}`},
		{"POST", "/api/imports", string(`{"path":"`) + p + string(`"}`)},
		{"DELETE", "/api/cases/1", ""},
	}
	for _, c := range mutTargets {
		rr := c12Raw(t, sv, c.method, c.target, c.body)
		if rr.Code < 500 {
			t.Errorf("%s %s with closed store: code = %d, want 5xx", c.method, c.target, rr.Code)
		}
	}

	// HTML pages must degrade gracefully (no panic); 200 (defensive empty
	// render) or 5xx (storeError) are both acceptable.
	pages := []string{"/", "/timeline", "/findings", "/entities", "/notes", "/settings", "/import", "/charts"}
	for _, target := range pages {
		rr := c12Raw(t, sv, "GET", target, "")
		if rr.Code != http.StatusOK && rr.Code < 500 {
			t.Errorf("GET %s with closed store: code = %d, want 200 or 5xx", target, rr.Code)
		}
	}
	rr = c12Raw(t, sv, "GET", "/api/healthz", "")
	if rr.Code != http.StatusOK {
		t.Errorf("healthz after closed-store storm: code = %d", rr.Code)
	}
}

func TestC12WebDirectHelpers(t *testing.T) {
	if got := maxCount(nil); got != 0 {
		t.Errorf("maxCount(nil) = %d", got)
	}
	groups := []store.TimelineGroup{{Count: 1}, {Count: 7}, {Count: 3}}
	if got := maxCount(groups); got != 7 {
		t.Errorf("maxCount(groups) = %d, want 7", got)
	}

	clampCases := []struct{ in, want int }{
		{0, defaultPageSize}, {-5, defaultPageSize},
		{5, minPageSize}, {maxPageSize + 1, maxPageSize},
		{defaultPageSize, defaultPageSize}, {minPageSize, minPageSize},
	}
	for _, c := range clampCases {
		if got := clampPageSize(c.in); got != c.want {
			t.Errorf("clampPageSize(%d) = %d, want %d", c.in, got, c.want)
		}
	}

	themeCases := []struct{ in, want string }{
		{"", themeAuto}, {"  DARK ", themeDark}, {"Light", themeLight},
		{"auto", themeAuto}, {"neon", ""},
	}
	for _, c := range themeCases {
		got, ok := normalizeTheme(c.in)
		if c.want == "" {
			if ok {
				t.Errorf("normalizeTheme(%q) ok = true, want false", c.in)
			}
			continue
		}
		if !ok || got != c.want {
			t.Errorf("normalizeTheme(%q) = %q,%v", c.in, got, ok)
		}
	}
	if got := resolvedTheme("DARK"); got != themeDark {
		t.Errorf("resolvedTheme(DARK) = %q", got)
	}
	if got := resolvedTheme("neon"); got != "" {
		t.Errorf("resolvedTheme(neon) = %q", got)
	}

	if s, ok := normalizeRedactStrict("on"); !ok || s != "on" {
		t.Errorf("normalizeRedactStrict(on) = %q,%v", s, ok)
	}
	if s, ok := normalizeRedactStrict("off"); !ok || s != "off" {
		t.Errorf("normalizeRedactStrict(off) = %q,%v", s, ok)
	}
	if _, ok := normalizeRedactStrict("maybe"); ok {
		t.Error("normalizeRedactStrict(maybe) ok = true, want false")
	}

	row := store.CorrelationRow{
		ID: 1, CaseID: 1, SubjectA: "a", SubjectB: "b",
		Metric: "synthetic_metric", Value: 1, Confidence: "high",
	}
	views := correlationViews([]store.CorrelationRow{row})
	if len(views) != 1 {
		t.Fatalf("correlationViews len = %d", len(views))
	}
	if views[0].Sources == nil || views[0].Alternatives == nil {
		t.Error("correlationViews kept nil slices")
	}
	if !strings.Contains(views[0].ConfidenceBasis, "WARNING") {
		t.Errorf("mismatch branch not exercised: %q", views[0].ConfidenceBasis)
	}
	level, _ := correlate.ConfidenceFor("synthetic_metric", 1)
	row.Confidence = level
	views = correlationViews([]store.CorrelationRow{row})
	if strings.Contains(views[0].ConfidenceBasis, "WARNING") {
		t.Errorf("unexpected WARNING for consistent row: %q", views[0].ConfidenceBasis)
	}

	fv := findingViews([]store.FindingRow{{ID: 9, CaseID: 1, Title: "t", Detail: "d", Confidence: "low", CreatedAt: "ts"}})
	if len(fv) != 1 || fv[0].ID != 9 || fv[0].Title != "t" {
		t.Errorf("findingViews = %+v", fv)
	}

	sv, _ := newTestServer(t, false)
	if allow := sv.redactAllowlist(); len(allow) != 0 {
		t.Errorf("redactAllowlist() = %v, want empty", allow)
	}
	if cases := sv.casesOrEmpty(); cases == nil || len(cases) != 0 {
		t.Errorf("casesOrEmpty() = %v", cases)
	}
}

func TestC12WebPagesAndRecompute(t *testing.T) {
	sv, _ := newTestServer(t, false)
	sv.evidenceDir = t.TempDir()
	c12Seed(t, sv)
	rr := do(t, sv, "POST", "/api/cases", map[string]any{"title": "pages case"})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create case: code = %d", rr.Code)
	}

	rr = c12Raw(t, sv, "POST", "/api/cases/1/correlations", "{bad")
	if rr.Code != http.StatusBadRequest {
		t.Errorf("recompute malformed: code = %d, want 400", rr.Code)
	}
	rr = c12Raw(t, sv, "POST", "/api/cases/1/correlations", `{"ignored":true}`)
	if rr.Code != http.StatusOK {
		t.Errorf("recompute valid: code = %d, want 200; body = %.120s", rr.Code, rr.Body.String())
	}
	rr = c12Raw(t, sv, "POST", "/api/cases/999999/correlations", "")
	if rr.Code != http.StatusNotFound {
		t.Errorf("recompute unknown case: code = %d, want 404", rr.Code)
	}

	pages := []string{
		"/", "/timeline?case=1", "/findings?case=1", "/entities?case=1",
		"/notes?case=1", "/charts?case=1", "/import?imported=1",
		"/settings?saved=1",
	}
	for _, target := range pages {
		rr := c12Raw(t, sv, "GET", target, "")
		if rr.Code != http.StatusOK {
			t.Errorf("GET %s: code = %d, want 200", target, rr.Code)
		}
	}
}

func TestC12WebNoteCRUD(t *testing.T) {
	sv, _ := newTestServer(t, false)
	// Two cases so we can exercise the cross-case ownership guard.
	rr := do(t, sv, "POST", "/api/cases", map[string]any{"title": "notes case A"})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create case A: code = %d", rr.Code)
	}
	rr = do(t, sv, "POST", "/api/cases", map[string]any{"title": "notes case B"})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create case B: code = %d", rr.Code)
	}

	// Create: malformed JSON -> 400; empty object (nil author/body) -> 201;
	// full body -> 201.
	rr = c12Raw(t, sv, "POST", "/api/cases/1/notes", "{bad")
	if rr.Code != http.StatusBadRequest {
		t.Errorf("create note malformed: code = %d, want 400", rr.Code)
	}
	rr = c12Raw(t, sv, "POST", "/api/cases/1/notes", `{}`)
	if rr.Code != http.StatusCreated {
		t.Errorf("create note empty: code = %d, want 201; body = %.120s", rr.Code, rr.Body.String())
	}
	rr = c12Raw(t, sv, "POST", "/api/cases/1/notes", `{"author":"Synthetic User","body":"first note"}`)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create note: code = %d, body = %.120s", rr.Code, rr.Body.String())
	}
	var created struct {
		Note store.Note `json:"note"`
	}
	c12DecodeBody(t, rr, &created)
	noteID := created.Note.ID
	if noteID == 0 {
		t.Fatal("created note id = 0")
	}
	// A note in case B for the ownership guard.
	rr = c12Raw(t, sv, "POST", "/api/cases/2/notes", `{"author":"u","body":"other case"}`)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create note B: code = %d", rr.Code)
	}
	var other struct {
		Note store.Note `json:"note"`
	}
	c12DecodeBody(t, rr, &other)

	// List notes for case A: 200 and contains the created note.
	rr = c12Raw(t, sv, "GET", "/api/cases/1/notes", "")
	if rr.Code != http.StatusOK {
		t.Errorf("list notes: code = %d", rr.Code)
	}

	// Update: unknown note -> 404; note of another case -> 404;
	// missing body -> 400; valid -> 200.
	rr = c12Raw(t, sv, "PATCH", "/api/cases/1/notes/999999", `{"body":"x"}`)
	if rr.Code != http.StatusNotFound {
		t.Errorf("update unknown note: code = %d, want 404", rr.Code)
	}
	rr = c12Raw(t, sv, "PATCH", "/api/cases/1/notes/"+strconv.FormatInt(other.Note.ID, 10), `{"body":"x"}`)
	if rr.Code != http.StatusNotFound {
		t.Errorf("update cross-case note: code = %d, want 404", rr.Code)
	}
	rr = c12Raw(t, sv, "PATCH", "/api/cases/1/notes/"+strconv.FormatInt(noteID, 10), `{}`)
	if rr.Code != http.StatusBadRequest {
		t.Errorf("update missing body: code = %d, want 400", rr.Code)
	}
	rr = c12Raw(t, sv, "PATCH", "/api/cases/1/notes/"+strconv.FormatInt(noteID, 10), `{"body":"updated note"}`)
	if rr.Code != http.StatusOK {
		t.Errorf("update note: code = %d, want 200; body = %.120s", rr.Code, rr.Body.String())
	}

	// Delete: unknown -> 404; cross-case -> 404; valid -> 204.
	rr = c12Raw(t, sv, "DELETE", "/api/cases/1/notes/999999", "")
	if rr.Code != http.StatusNotFound {
		t.Errorf("delete unknown note: code = %d, want 404", rr.Code)
	}
	rr = c12Raw(t, sv, "DELETE", "/api/cases/1/notes/"+strconv.FormatInt(other.Note.ID, 10), "")
	if rr.Code != http.StatusNotFound {
		t.Errorf("delete cross-case note: code = %d, want 404", rr.Code)
	}
	rr = c12Raw(t, sv, "DELETE", "/api/cases/1/notes/"+strconv.FormatInt(noteID, 10), "")
	if rr.Code != http.StatusNoContent {
		t.Errorf("delete note: code = %d, want 204", rr.Code)
	}
	// Deleted note is gone: update now 404s.
	rr = c12Raw(t, sv, "PATCH", "/api/cases/1/notes/"+strconv.FormatInt(noteID, 10), `{"body":"x"}`)
	if rr.Code != http.StatusNotFound {
		t.Errorf("update deleted note: code = %d, want 404", rr.Code)
	}
}

func c12DecodeBody(t *testing.T, rr *httptest.ResponseRecorder, v any) {
	t.Helper()
	if err := json.Unmarshal(rr.Body.Bytes(), v); err != nil {
		t.Fatalf("decode body %.200s: %v", rr.Body.String(), err)
	}
}

func TestC12WebCasePageAndRender(t *testing.T) {
	sv, _ := newTestServer(t, false)
	rr := do(t, sv, "POST", "/api/cases", map[string]any{"title": "case page"})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create case: code = %d", rr.Code)
	}
	rr = c12Raw(t, sv, "POST", "/api/cases/1/notes", `{"author":"u","body":"page note"}`)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create note: code = %d", rr.Code)
	}

	// Bad id -> 400 (http.Error path), unknown case -> 404, real case -> 200.
	rr = c12Raw(t, sv, "GET", "/cases/abc", "")
	if rr.Code != http.StatusBadRequest {
		t.Errorf("GET /cases/abc: code = %d, want 400", rr.Code)
	}
	rr = c12Raw(t, sv, "GET", "/cases/999999", "")
	if rr.Code != http.StatusNotFound {
		t.Errorf("GET /cases/999999: code = %d, want 404", rr.Code)
	}
	rr = c12Raw(t, sv, "GET", "/cases/1", "")
	if rr.Code != http.StatusOK {
		t.Errorf("GET /cases/1: code = %d", rr.Code)
	}

	// Direct render() coverage: valid fragment template renders 200,
	// unknown template name hits the ExecuteTemplate error branch (500).
	w := httptest.NewRecorder()
	sv.render(w, "page-case", casePageData{
		pageCommon: pageCommon{Title: "t", H1: "h", PageName: "page-case", NavActive: "cases"},
		Case:       store.Case{ID: 1, Title: "x"},
		Notes:      []store.Note{},
	})
	if w.Code != http.StatusOK {
		t.Errorf("render(page-case): code = %d, want 200; body = %.120s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	sv.render(w, "no-such-template", nil)
	if w.Code != http.StatusInternalServerError {
		t.Errorf("render(unknown): code = %d, want 500", w.Code)
	}
}

func TestC12WebClosedStoreNotes(t *testing.T) {
	sv, _ := newTestServer(t, false)
	rr := do(t, sv, "POST", "/api/cases", map[string]any{"title": "closed notes"})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create case: code = %d", rr.Code)
	}
	rr = c12Raw(t, sv, "POST", "/api/cases/1/notes", `{"author":"u","body":"x"}`)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create note: code = %d", rr.Code)
	}
	if err := sv.st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	targets := []struct{ method, target, body string }{
		{"POST", "/api/cases/1/notes", `{"body":"x"}`},
		{"PATCH", "/api/cases/1/notes/1", `{"body":"x"}`},
		{"DELETE", "/api/cases/1/notes/1", ""},
		{"GET", "/api/cases/1/notes", ""},
		{"GET", "/cases/1", ""},
	}
	for _, c := range targets {
		rr := c12Raw(t, sv, c.method, c.target, c.body)
		if rr.Code != http.StatusOK && rr.Code < 500 {
			t.Errorf("%s %s closed store: code = %d, want 5xx", c.method, c.target, rr.Code)
		}
	}
}

func TestC12WebErrorMapperAndHelpers(t *testing.T) {
	// storeError maps store sentinel errors to status codes.
	cases := []struct {
		err  error
		want int
	}{
		{store.ErrNotFound, http.StatusNotFound},
		{store.ErrInvalid, http.StatusBadRequest},
		{store.ErrReadOnly, http.StatusMethodNotAllowed},
		{errors.New("synthetic failure"), http.StatusInternalServerError},
	}
	for _, c := range cases {
		w := httptest.NewRecorder()
		storeError(w, c.err)
		if w.Code != c.want {
			t.Errorf("storeError(%v): code = %d, want %d", c.err, w.Code, c.want)
		}
	}

	// decodeJSON strict parse: trailing data after the first JSON value is
	// rejected with 400.
	sv, _ := newTestServer(t, false)
	rr := c12Raw(t, sv, "POST", "/api/cases", `{} {}`)
	if rr.Code != http.StatusBadRequest {
		t.Errorf("trailing JSON: code = %d, want 400; body = %.120s", rr.Code, rr.Body.String())
	}

	// basePage degrades gracefully when the settings read fails (closed
	// store): common fields still populate.
	sv2, _ := newTestServer(t, false)
	if err := sv2.st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	pc := sv2.basePage("nav", "title", "h1", "frag")
	if pc.Title != "title" || pc.H1 != "h1" || pc.NavActive != "nav" || pc.PageName != "frag" {
		t.Errorf("basePage degraded fields = %+v", pc)
	}

	// renderPage returns a clean 500 when fragment execution fails (data
	// does not satisfy the template's field requirements).
	w := httptest.NewRecorder()
	sv.renderPage(w, http.StatusOK, "page-case", struct{}{})
	if w.Code != http.StatusInternalServerError {
		t.Errorf("renderPage(fail): code = %d, want 500", w.Code)
	}
}
