package web

// C07 independent Oracle review corrections (2026-12-21). Each test maps to a
// reviewed finding:
//
//	F1    settings validation must be atomic: a request carrying one invalid
//	      value must not persist the other valid value.
//	F2/F4 the dark --border token must clear 3:1 against BOTH --bg and
//	      --surface; the a11y gate must also parse the prefers-color-scheme
//	      media block (parity with the explicit dark block + AA contrast).
//	F3    form failures must associate the error message with the offending
//	      field (aria-describedby/aria-invalid) and echo submitted values.
//	F5    chart meter aria-labels must state the actual unit
//	      (events/entities/findings), not a hard-coded "events".
//	F7    security headers (CSP, nosniff) must ride on EVERY response,
//	      including JSON endpoints, 404s and static assets.
//	F8    assertion hardening: group-block counts, page_size round-trip,
//	      503 body text, q round-trip without double-encoding.

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// c07PostForm posts an urlencoded form body through the full handler chain
// (read-only guard included).
func c07PostForm(t *testing.T, sv *Server, target, form string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	sv.Handler().ServeHTTP(rr, req)
	return rr
}

// ---- F1: atomic settings writes -----------------------------------------

// TestC07SettingsFormInvalidPageSizeNoSideEffect: POST /settings with a valid
// theme but an out-of-range page_size must 400 WITHOUT persisting the theme.
func TestC07SettingsFormInvalidPageSizeNoSideEffect(t *testing.T) {
	sv, _ := newTestServer(t, false)
	rr := c07PostForm(t, sv, "/settings", "theme=dark&page_size=999")
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("theme=dark&page_size=999 = %d, want 400", rr.Code)
	}
	got := do(t, sv, http.MethodGet, "/api/settings", nil)
	if strings.Contains(got.Body.String(), `"theme":"dark"`) {
		t.Errorf("theme was persisted despite the 400 on page_size: %s", got.Body.String())
	}
	// Reverse direction: invalid theme must not persist a valid page_size.
	rr = c07PostForm(t, sv, "/settings", "theme=bogus&page_size=250")
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("theme=bogus&page_size=250 = %d, want 400", rr.Code)
	}
	got = do(t, sv, http.MethodGet, "/api/settings", nil)
	if strings.Contains(got.Body.String(), `"page_size":"250"`) {
		t.Errorf("page_size was persisted despite the 400 on theme: %s", got.Body.String())
	}
}

// TestC07SettingsJSONInvalidValueNoSideEffect: the JSON API must validate both
// fields before persisting either.
func TestC07SettingsJSONInvalidValueNoSideEffect(t *testing.T) {
	sv, _ := newTestServer(t, false)
	rr := do(t, sv, http.MethodPost, "/api/settings", map[string]any{"theme": "dark", "page_size": 999})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("JSON theme=dark page_size=999 = %d, want 400", rr.Code)
	}
	got := do(t, sv, http.MethodGet, "/api/settings", nil)
	if strings.Contains(got.Body.String(), `"theme":"dark"`) {
		t.Errorf("theme persisted despite 400: %s", got.Body.String())
	}
	rr = do(t, sv, http.MethodPost, "/api/settings", map[string]any{"theme": "bogus", "page_size": 250})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("JSON theme=bogus = %d, want 400", rr.Code)
	}
	got = do(t, sv, http.MethodGet, "/api/settings", nil)
	if strings.Contains(got.Body.String(), `"page_size":"250"`) {
		t.Errorf("page_size persisted despite 400: %s", got.Body.String())
	}
}

// ---- F2/F4: media block parity + contrast --------------------------------

// TestC07MediaBlockMatchesDarkBlock: the prefers-color-scheme media block must
// carry the same token values as the explicit dark block (parity) and must
// satisfy the same AA contrast requirements.
func TestC07MediaBlockMatchesDarkBlock(t *testing.T) {
	dark := cssTokens(t, `:root[data-theme="dark"] {`)
	if len(dark) == 0 {
		t.Fatal("no tokens parsed from the explicit dark block")
	}
	media := cssTokens(t, `:root:not([data-theme="light"]) {`)
	if len(media) == 0 {
		t.Fatal("no tokens parsed from the prefers-color-scheme media block")
	}
	for name, want := range dark {
		got, ok := media[name]
		if !ok {
			t.Errorf("media block is missing --%s (parity with dark block)", name)
		} else if got != want {
			t.Errorf("media --%s = %s, explicit dark block = %s (parity)", name, got, want)
		}
	}
	assertThemeAA(t, media, "media(prefers-color-scheme: dark)")
}

// ---- F3: form error association + echo ------------------------------------

// TestC07SettingsFormFailureAssociatesError: the failure render must mark the
// page-size input as invalid, associate it with the error message, and echo the
// submitted value.
func TestC07SettingsFormFailureAssociatesError(t *testing.T) {
	sv, _ := newTestServer(t, false)
	rr := c07PostForm(t, sv, "/settings", "theme=bogus&page_size=250")
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("settings failure = %d, want 400", rr.Code)
	}
	body := rr.Body.String()
	if !strings.Contains(body, `aria-describedby="settings-error"`) {
		t.Errorf("page-size input is not associated with the error message: %.400s", body)
	}
	if !strings.Contains(body, `aria-invalid="true"`) {
		t.Errorf("page-size input lacks aria-invalid: %.400s", body)
	}
	if !strings.Contains(body, `value="250"`) {
		t.Errorf("failure page should echo the submitted page_size=250: %.400s", body)
	}
}

// TestC07ImportFormFailureEchoesPath: the import failure render must echo the
// submitted path and associate the error with the path input.
func TestC07ImportFormFailureEchoesPath(t *testing.T) {
	sv, _ := newTestServer(t, false)
	rr := c07PostForm(t, sv, "/import", "path=/nonexistent/file.jsonl")
	if rr.Code != http.StatusServiceUnavailable {
		// The test server has no evidence dir, so the 503 guard fires first.
		t.Fatalf("import failure = %d, want 503", rr.Code)
	}
	body := rr.Body.String()
	if !strings.Contains(body, `value="/nonexistent/file.jsonl"`) {
		t.Errorf("failure page should echo the submitted path: %.400s", body)
	}
	if !strings.Contains(body, `aria-describedby="import-error"`) {
		t.Errorf("path input is not associated with the error message: %.400s", body)
	}
}

// ---- F5: chart units -----------------------------------------------------

// TestC07ChartBarUnits: chart meter aria-labels must state the real unit.
func TestC07ChartBarUnits(t *testing.T) {
	sv, _ := newTestServer(t, false)
	sv.SetEvidenceDir(t.TempDir())
	c05WebSeed(t, sv, "C07 units case", 4)
	// Import the JSONL fixture (structured entities) so the entity chart has rows.
	rr := do(t, sv, http.MethodPost, "/api/imports", map[string]any{
		"path": "../../fixtures/datasets/02-auth-events-jsonl/auth-events.jsonl",
	})
	if rr.Code != http.StatusCreated && rr.Code != http.StatusOK {
		t.Fatalf("import = %d: %s", rr.Code, rr.Body.String())
	}
	rr = do(t, sv, http.MethodGet, "/charts", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("charts = %d", rr.Code)
	}
	body := rr.Body.String()
	if !strings.Contains(body, ` events"`) {
		t.Errorf("timeline chart meters should label the unit 'events': %.300s", body)
	}
	if !strings.Contains(body, ` entities"`) {
		t.Errorf("entity-type chart meters should label the unit 'entities', not 'events': %.300s", body)
	}
}

// ---- F7: security headers everywhere ---------------------------------------

// TestC07SecurityHeadersOnAllResponses: CSP and nosniff must ride on every
// response class, not just server-rendered pages.
func TestC07SecurityHeadersOnAllResponses(t *testing.T) {
	sv, _ := newTestServer(t, false)
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/api/settings", http.StatusOK},
		{http.MethodGet, "/nope", http.StatusNotFound},
		{http.MethodGet, "/static/styles.css", http.StatusOK},
		{http.MethodGet, "/", http.StatusOK},
	} {
		rr := do(t, sv, tc.method, tc.path, nil)
		if rr.Code != tc.want {
			t.Fatalf("%s %s = %d, want %d", tc.method, tc.path, rr.Code, tc.want)
		}
		if rr.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s %s: X-Content-Type-Options missing", tc.method, tc.path)
		}
		if rr.Header().Get("Content-Security-Policy") == "" {
			t.Errorf("%s %s: Content-Security-Policy missing", tc.method, tc.path)
		}
	}
}

// ---- F8: q round-trip ------------------------------------------------------

// TestC07TimelineQRoundTrip: a q filter survives the next-page link without the
// whole query string being double-encoded (the pre-fix paging bug).
func TestC07TimelineQRoundTrip(t *testing.T) {
	sv, _ := newTestServer(t, false)
	c05WebSeed(t, sv, "C07 q case", 5)
	rr := do(t, sv, http.MethodGet, "/timeline?q=login&limit=2", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("timeline?q=login = %d", rr.Code)
	}
	body := rr.Body.String()
	if !strings.Contains(body, "Next page") {
		t.Fatalf("expected a next-page link: %.300s", body)
	}
	link := extractTimelineLink(t, body)
	if strings.Contains(link, "%25") || strings.Contains(strings.ToLower(link), "cursor%3d") || strings.Contains(strings.ToLower(link), "q%3d") {
		t.Errorf("paging link is double-encoded: %s", link)
	}
	rr2 := do(t, sv, http.MethodGet, link, nil)
	if rr2.Code != http.StatusOK {
		t.Fatalf("followed q paging link = %d", rr2.Code)
	}
}
