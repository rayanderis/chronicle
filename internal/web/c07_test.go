package web

// C07 UI acceptance tests (plan §8 C07, §12): every HTML page renders the
// shared accessible skeleton with correct aria-current navigation, the theme
// preference round-trips through the settings KV, forms are guarded in
// read-only mode, and list pages honour validation and paging. All data is
// synthetic and in-process; nothing touches the network or live systems.

import (
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"chronicle/internal/store"
)

// doForm posts an url-encoded form the way the C07 no-JS pages do.
func doForm(t *testing.T, sv *Server, target string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	sv.Handler().ServeHTTP(rr, req)
	return rr
}

// TestC07PagesRenderSkeleton checks every C07 page: 200, HTML skeleton
// (skip link, main landmark, stylesheet, module script) and the page's own
// nav link marked aria-current="page".
func TestC07PagesRenderSkeleton(t *testing.T) {
	sv, _ := newTestServer(t, false)
	c05WebSeed(t, sv, "C07 UI test case", 5)
	pages := []string{"/", "/timeline", "/findings", "/entities", "/charts", "/notes", "/settings", "/import"}
	for _, p := range pages {
		rr := do(t, sv, http.MethodGet, p, nil)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200 (body: %.200s)", p, rr.Code, rr.Body.String())
		}
		if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
			t.Errorf("GET %s content-type = %q, want text/html", p, ct)
		}
		body := rr.Body.String()
		for _, want := range []string{
			"<!DOCTYPE html>",
			`class="skip-link"`,
			`<main id="main" tabindex="-1">`,
			`/static/styles.css`,
			`<script type="module" src="/static/app.js">`,
			"aria-current=\"page\"",
			"Offline evidence timeline",
		} {
			if !strings.Contains(body, want) {
				t.Errorf("GET %s body missing %q", p, want)
			}
		}
		// The active nav entry must be this page's own link.
		navHref := p
		if navHref == "/" {
			navHref = `href="/" aria-current="page"`
		} else {
			navHref = `href="` + p + `" aria-current="page"`
		}
		if !strings.Contains(body, navHref) {
			t.Errorf("GET %s: no aria-current nav entry %q", p, navHref)
		}
	}
}

// TestC07ThemeRoundTrip: the settings form persists theme and page_size in the
// KV store, validates input, and the choice is echoed as data-theme on <html>.
func TestC07ThemeRoundTrip(t *testing.T) {
	sv, _ := newTestServer(t, false)
	// Default: auto theme → no data-theme attribute (follows OS).
	rr := do(t, sv, http.MethodGet, "/", nil)
	if strings.Contains(rr.Body.String(), "data-theme=") {
		t.Errorf("default page should not pin data-theme, got: %.200s", rr.Body.String())
	}
	// dark
	rr = doForm(t, sv, "/settings", url.Values{"theme": []string{"dark"}})
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("POST /settings theme=dark = %d, want 303", rr.Code)
	}
	if loc := rr.Header().Get("Location"); loc != "/settings?saved=1" {
		t.Errorf("Location = %q, want /settings?saved=1", loc)
	}
	rr = do(t, sv, http.MethodGet, "/", nil)
	if !strings.Contains(rr.Body.String(), `<html data-theme="dark" lang="en">`) {
		t.Errorf("page should pin data-theme=dark after save: %.200s", rr.Body.String())
	}
	if v, ok, err := sv.st.GetSetting("theme"); err != nil || !ok || v != "dark" {
		t.Errorf("GetSetting(theme) = %q,%v,%v; want dark,true,nil", v, ok, err)
	}
	// light
	doForm(t, sv, "/settings", url.Values{"theme": []string{"light"}})
	rr = do(t, sv, http.MethodGet, "/", nil)
	if !strings.Contains(rr.Body.String(), `<html data-theme="light" lang="en">`) {
		t.Errorf("page should pin data-theme=light after save: %.200s", rr.Body.String())
	}
	// back to auto clears the attribute
	doForm(t, sv, "/settings", url.Values{"theme": []string{"auto"}})
	rr = do(t, sv, http.MethodGet, "/", nil)
	if strings.Contains(rr.Body.String(), "data-theme=") {
		t.Errorf("auto theme should not pin data-theme: %.200s", rr.Body.String())
	}
	// invalid theme rejected with 400 and an accessible alert
	rr = doForm(t, sv, "/settings", url.Values{"theme": []string{"neon"}})
	if rr.Code != http.StatusBadRequest {
		t.Errorf("POST /settings theme=neon = %d, want 400", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "theme must be one of") {
		t.Errorf("400 body should explain allowed themes: %.200s", rr.Body.String())
	}
	// invalid page size rejected
	rr = doForm(t, sv, "/settings", url.Values{"page_size": []string{"1"}})
	if rr.Code != http.StatusBadRequest {
		t.Errorf("POST /settings page_size=1 = %d, want 400", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "page size must be") {
		t.Errorf("400 body should explain page size bounds: %.200s", rr.Body.String())
	}
	// page_size persists and clamps list pages
	doForm(t, sv, "/settings", url.Values{"page_size": []string{"500"}})
	if n := sv.getPageSize(); n != 500 {
		t.Errorf("getPageSize = %d, want 500", n)
	}
}

// TestC07ReadOnlyBlocksFormWrites: in read-only mode every C07 write form is
// rejected with 405 and the pages render the disabled-state hints.
func TestC07ReadOnlyBlocksFormWrites(t *testing.T) {
	// A read-only handle cannot create the DB file, so bootstrap it RW first.
	dbPath := filepath.Join(t.TempDir(), "e2e.db")
	stRW, err := store.Open(store.Options{Path: dbPath, Actor: "test-actor"})
	if err != nil {
		t.Fatalf("bootstrap store: %v", err)
	}
	if err := stRW.Close(); err != nil {
		t.Fatalf("close bootstrap store: %v", err)
	}
	sv, _ := newTestServerAt(t, dbPath, true)
	rr := doForm(t, sv, "/settings", url.Values{"theme": []string{"dark"}})
	if rr.Code != http.StatusMethodNotAllowed {
		t.Errorf("RO POST /settings = %d, want 405", rr.Code)
	}
	rr = doForm(t, sv, "/import", url.Values{"path": []string{"/nonexistent"}})
	if rr.Code != http.StatusMethodNotAllowed {
		t.Errorf("RO POST /import = %d, want 405", rr.Code)
	}
	rr = do(t, sv, http.MethodGet, "/settings", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("RO GET /settings = %d, want 200", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "Read-only mode") {
		t.Errorf("RO settings page should mention read-only mode: %.200s", rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "disabled") {
		t.Errorf("RO settings page should show disabled controls: %.200s", rr.Body.String())
	}
	// The RO banner is a live-region status on every page.
	rr = do(t, sv, http.MethodGet, "/import", nil)
	if !strings.Contains(rr.Body.String(), `role="status"`) {
		t.Errorf("RO import page should carry a role=status banner: %.200s", rr.Body.String())
	}
}

// TestC07ImportFormValidation: the no-JS import form validates path and case
// before touching the evidence dir.
func TestC07ImportFormValidation(t *testing.T) {
	sv, _ := newTestServer(t, false)
	sv.SetEvidenceDir(t.TempDir())
	rr := doForm(t, sv, "/import", url.Values{"path": []string{""}})
	if rr.Code != http.StatusBadRequest {
		t.Errorf("empty path = %d, want 400", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "path is required") {
		t.Errorf("400 body should say path is required: %.200s", rr.Body.String())
	}
	rr = doForm(t, sv, "/import", url.Values{"path": []string{t.TempDir() + "/missing.csv"}})
	if rr.Code != http.StatusNotFound {
		t.Errorf("missing file = %d, want 404", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "source file not found") {
		t.Errorf("404 body should say source file not found: %.200s", rr.Body.String())
	}
	// Evidence dir unset → 503, not a panic.
	sv2, _ := newTestServer(t, false)
	rr = doForm(t, sv2, "/import", url.Values{"path": []string{"x"}})
	if rr.Code != http.StatusServiceUnavailable {
		t.Errorf("no evidence dir = %d, want 503", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "evidence dir not configured") {
		t.Errorf("503 body should explain the missing evidence dir: %.200s", rr.Body.String())
	}
}

// TestC07ChartsGroupValidation: unsupported group_by is a 400; supported keys
// render bar blocks.
func TestC07ChartsGroupValidation(t *testing.T) {
	sv, _ := newTestServer(t, false)
	c05WebSeed(t, sv, "C07 charts case", 4)
	rr := do(t, sv, http.MethodGet, "/charts?by=bogus", nil)
	if rr.Code != http.StatusBadRequest {
		t.Errorf("charts?by=bogus = %d, want 400", rr.Code)
	}
	for _, by := range []string{"day", "hour", "kind", "actor", "outcome"} {
		rr := do(t, sv, http.MethodGet, "/charts?by="+by, nil)
		if rr.Code != http.StatusOK {
			t.Errorf("charts?by=%s = %d, want 200", by, rr.Code)
		}
	}
	// Hardened assertions: the default view renders three timeline group
	// blocks (kind, outcome, actor); a single supported group renders one.
	rr = do(t, sv, http.MethodGet, "/charts", nil)
	if n := strings.Count(rr.Body.String(), "Timeline events by"); n != 3 {
		t.Errorf("default charts render %d timeline group blocks, want 3", n)
	}
	rr = do(t, sv, http.MethodGet, "/charts?by=day", nil)
	if n := strings.Count(rr.Body.String(), "Timeline events by"); n != 1 {
		t.Errorf("charts?by=day renders %d timeline group blocks, want 1", n)
	}
}

// TestC07TimelinePaging: the timeline page honours limit and exposes a
// server-built cursor link that fetches the next page.
func TestC07TimelinePaging(t *testing.T) {
	sv, _ := newTestServer(t, false)
	c05WebSeed(t, sv, "C07 paging case", 5)
	rr := do(t, sv, http.MethodGet, "/timeline?limit=2", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("timeline?limit=2 = %d", rr.Code)
	}
	body := rr.Body.String()
	if !strings.Contains(body, "Next page") {
		t.Fatalf("expected a next-page link with 5 events and limit=2: %.300s", body)
	}
	// Extract the cursor link and follow it. The href lives in an HTML
	// attribute, so '&amp;' entities decode back to '&' (as a browser would).
	link := extractTimelineLink(t, body)
	rr2 := do(t, sv, http.MethodGet, link, nil)
	if rr2.Code != http.StatusOK {
		t.Fatalf("followed paging link = %d", rr2.Code)
	}
	if !strings.Contains(rr2.Body.String(), "Next page") {
		t.Errorf("second page should still page (5 events, limit=2): %.300s", rr2.Body.String())
	}
	link3 := extractTimelineLink(t, rr2.Body.String())
	rr3 := do(t, sv, http.MethodGet, link3, nil)
	if rr3.Code != http.StatusOK {
		t.Fatalf("third page = %d", rr3.Code)
	}
	if strings.Contains(rr3.Body.String(), "Next page") {
		t.Errorf("third page must be the last (5 events, limit=2): %.300s", rr3.Body.String())
	}
	if rows := strings.Count(rr3.Body.String(), "<tr"); rows != 2 {
		t.Errorf("third page should hold the final 1 event (+header row), got %d <tr", rows)
	}
}

// extractTimelineLink pulls the next-page href out of a rendered timeline page
// and returns it in the browser-visible form (HTML entities decoded).
func extractTimelineLink(t *testing.T, body string) string {
	t.Helper()
	i := strings.Index(body, `href="/timeline?`)
	if i < 0 {
		t.Fatalf("no timeline next link in body: %.300s", body)
	}
	rest := body[i+len(`href="`):]
	j := strings.Index(rest, `"`)
	if j < 0 {
		t.Fatalf("unterminated href in body")
	}
	return html.UnescapeString(rest[:j])
}

// TestC07SettingsJSONAPI: the JSON mirror of the settings form works and is
// consistent with the form path.
func TestC07SettingsJSONAPI(t *testing.T) {
	sv, _ := newTestServer(t, false)
	rr := do(t, sv, http.MethodGet, "/api/settings", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/settings = %d", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), `"settings"`) {
		t.Errorf("expected settings object in body: %s", rr.Body.String())
	}
	rr = do(t, sv, http.MethodPost, "/api/settings", map[string]any{"theme": "dark", "page_size": 100})
	if rr.Code != http.StatusOK {
		t.Fatalf("POST /api/settings = %d: %s", rr.Code, rr.Body.String())
	}
	rr = do(t, sv, http.MethodGet, "/api/settings", nil)
	if !strings.Contains(rr.Body.String(), `"theme":"dark"`) {
		t.Errorf("theme should round-trip via JSON API: %s", rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), `"page_size":"100"`) {
		t.Errorf("page_size should round-trip via JSON API: %s", rr.Body.String())
	}
}
