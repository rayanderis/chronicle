package web

// C15 regression tests for F-C14-01 (docs/audit-findings.md): the settings
// redact_allowlist key now has validated write paths through the JSON API
// and the HTML settings form. All data is synthetic and in-process.

import (
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestC15AllowlistAPIRoundTrip: POST /api/settings persists the normalized
// allow-list; GET reflects it; the audit log records the key, never the value.
func TestC15AllowlistAPIRoundTrip(t *testing.T) {
	sv, _ := newTestServer(t, false)
	rr := do(t, sv, "POST", "/api/settings", map[string]any{"redact_allowlist": " bob , alice ,, bob "})
	if rr.Code != http.StatusOK {
		t.Fatalf("api allowlist post: code = %d, body = %s", rr.Code, rr.Body.String())
	}
	rr = do(t, sv, "GET", "/api/settings", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("api settings get: code = %d", rr.Code)
	}
	m := decodeBody(t, rr)
	settings, _ := m["settings"].(map[string]any)
	if got := settings["redact_allowlist"]; got != "bob,alice" {
		t.Errorf("stored redact_allowlist = %v, want bob,alice", got)
	}
	// Audit records the key, never the value (settings KV contract).
	entries, err := sv.st.ListAudit(1000)
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	found := false
	for _, e := range entries {
		if e.Action == "settings.set" && e.Target == "settings:redact_allowlist" {
			found = true
		}
		if strings.Contains(e.Target, "bob,alice") || strings.Contains(e.DetailJSON, "bob,alice") {
			t.Errorf("audit row leaks the setting value: %+v", e)
		}
	}
	if !found {
		t.Errorf("no audit row for settings:redact_allowlist")
	}
	// Absent key means no change: a theme-only POST must not clear it.
	rr = do(t, sv, "POST", "/api/settings", map[string]any{"theme": "dark"})
	if rr.Code != http.StatusOK {
		t.Fatalf("theme-only post: code = %d, body = %s", rr.Code, rr.Body.String())
	}
	m = decodeBody(t, rr)
	settings, _ = m["settings"].(map[string]any)
	if got := settings["redact_allowlist"]; got != "bob,alice" {
		t.Errorf("theme-only post clobbered allow-list: %v", got)
	}
}

// TestC15AllowlistAPIValidation: control characters and over-cap lists are
// rejected with 400 and nothing is persisted (atomic validate-then-write);
// empty submissions clear the list.
func TestC15AllowlistAPIValidation(t *testing.T) {
	sv, _ := newTestServer(t, false)
	rr := do(t, sv, "POST", "/api/settings", map[string]any{"redact_allowlist": "bob,alice"})
	if rr.Code != http.StatusOK {
		t.Fatalf("seed post: code = %d, body = %s", rr.Code, rr.Body.String())
	}
	// Control character -> 400 and the previous value survives.
	rr = do(t, sv, "POST", "/api/settings", map[string]any{"redact_allowlist": "ok\x01name"})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("control-char post: code = %d, want 400", rr.Code)
	}
	rr = do(t, sv, "GET", "/api/settings", nil)
	m := decodeBody(t, rr)
	settings, _ := m["settings"].(map[string]any)
	if got := settings["redact_allowlist"]; got != "bob,alice" {
		t.Errorf("rejected post mutated stored value: %v", got)
	}
	// 257 unique names -> 400; 256 unique names -> 200.
	names := make([]string, 0, 257)
	for i := 0; i < 257; i++ {
		names = append(names, "name"+strconv.Itoa(i))
	}
	rr = do(t, sv, "POST", "/api/settings", map[string]any{"redact_allowlist": strings.Join(names, ",")})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("257-name post: code = %d, want 400", rr.Code)
	}
	rr = do(t, sv, "POST", "/api/settings", map[string]any{"redact_allowlist": strings.Join(names[:256], ",")})
	if rr.Code != http.StatusOK {
		t.Fatalf("256-name post: code = %d, body = %s", rr.Code, rr.Body.String())
	}
	// Empty and whitespace-only submissions clear the list.
	rr = do(t, sv, "POST", "/api/settings", map[string]any{"redact_allowlist": " , , "})
	if rr.Code != http.StatusOK {
		t.Fatalf("whitespace-only post: code = %d, body = %s", rr.Code, rr.Body.String())
	}
	rr = do(t, sv, "GET", "/api/settings", nil)
	m = decodeBody(t, rr)
	settings, _ = m["settings"].(map[string]any)
	if got := settings["redact_allowlist"]; got != "" {
		t.Errorf("whitespace-only submission should clear the list, got %q", got)
	}
}

// TestC15AllowlistFormRoundTrip: the HTML settings form persists the
// allow-list, echoes it back on the page, rejects control characters with a
// 400 failure page and leaves an omitted field untouched.
func TestC15AllowlistFormRoundTrip(t *testing.T) {
	sv, _ := newTestServer(t, false)
	rr := doForm(t, sv, "/settings", url.Values{
		"theme":            []string{"light"},
		"page_size":        []string{"20"},
		"redact_allowlist": []string{" bob, alice , bob "},
	})
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("form save: code = %d, body = %.200s", rr.Code, rr.Body.String())
	}
	rr = do(t, sv, "GET", "/settings", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("settings page: code = %d", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), `value="bob,alice"`) {
		t.Errorf("settings page does not echo the allow-list: %.300s", rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), `name="redact_allowlist"`) {
		t.Errorf("settings page is missing the allow-list input")
	}
	rr = do(t, sv, "GET", "/api/settings", nil)
	m := decodeBody(t, rr)
	settings, _ := m["settings"].(map[string]any)
	if got := settings["redact_allowlist"]; got != "bob,alice" {
		t.Errorf("form post did not persist: %v", got)
	}
	// Control character -> 400 failure page; stored value survives.
	rr = doForm(t, sv, "/settings", url.Values{
		"theme":            []string{"light"},
		"page_size":        []string{"20"},
		"redact_allowlist": []string{"bad\x01value"},
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("invalid form post: code = %d, want 400", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "redact_allowlist must be a comma-separated list of at most 256 names, 4096 bytes total") {
		t.Errorf("failure page lacks the allow-list message: %.300s", rr.Body.String())
	}
	rr = do(t, sv, "GET", "/api/settings", nil)
	m = decodeBody(t, rr)
	settings, _ = m["settings"].(map[string]any)
	if got := settings["redact_allowlist"]; got != "bob,alice" {
		t.Errorf("invalid form post mutated stored value: %v", got)
	}
	// Omitted field means no change.
	rr = doForm(t, sv, "/settings", url.Values{
		"theme":     []string{"light"},
		"page_size": []string{"20"},
	})
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("omitted-field form post: code = %d", rr.Code)
	}
	rr = do(t, sv, "GET", "/api/settings", nil)
	m = decodeBody(t, rr)
	settings, _ = m["settings"].(map[string]any)
	if got := settings["redact_allowlist"]; got != "bob,alice" {
		t.Errorf("omitted field clobbered allow-list: %v", got)
	}
}

// TestC15AllowlistStrictExportPreservesListedNames: with strict redaction on,
// an allow-list name written through the API survives the export while other
// entity names are masked.
func TestC15AllowlistStrictExportPreservesListedNames(t *testing.T) {
	sv, _ := newTestServer(t, false)
	caseID := c08Seed(t, sv)
	target := "/api/export?format=json&case=" + itoa64(caseID)
	// Baseline: strict on, no allow-list -> every entity name masked.
	rr := do(t, sv, "POST", "/api/settings", map[string]any{"redact_strict": "on"})
	if rr.Code != http.StatusOK {
		t.Fatalf("strict on: code = %d, body = %s", rr.Code, rr.Body.String())
	}
	rr = do(t, sv, "GET", target, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("export: code = %d, body = %s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "[REDACTED:entity]") {
		t.Errorf("strict on: entity masking missing")
	}
	if strings.Contains(rr.Body.String(), `"name": "bob"`) {
		t.Errorf("strict on without allow-list: bob should be masked")
	}
	// Allow-list bob through the API -> bob survives, alice stays masked.
	rr = do(t, sv, "POST", "/api/settings", map[string]any{"redact_allowlist": "bob"})
	if rr.Code != http.StatusOK {
		t.Fatalf("allowlist post: code = %d, body = %s", rr.Code, rr.Body.String())
	}
	rr = do(t, sv, "GET", target, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("export: code = %d, body = %s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), `"name": "bob"`) {
		t.Errorf("allow-listed name bob should survive strict export")
	}
	if strings.Contains(rr.Body.String(), `"name": "alice"`) {
		t.Errorf("non-allow-listed name alice should be masked in strict export")
	}
}

// TestC15AllowlistReadOnly: read-only mode rejects allow-list writes with 405
// and renders the control disabled.
func TestC15AllowlistReadOnly(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "e2e.db")
	_, _ = newTestServerAt(t, dbPath, false) // create the DB first
	sv, _ := newTestServerAt(t, dbPath, true)
	rr := do(t, sv, "POST", "/api/settings", map[string]any{"redact_allowlist": "bob"})
	if rr.Code != http.StatusMethodNotAllowed {
		t.Errorf("read-only api post: code = %d, want 405", rr.Code)
	}
	rr = doForm(t, sv, "/settings", url.Values{
		"theme":            []string{"light"},
		"page_size":        []string{"20"},
		"redact_allowlist": []string{"bob"},
	})
	if rr.Code != http.StatusMethodNotAllowed {
		t.Errorf("read-only form post: code = %d, want 405", rr.Code)
	}
	rr = do(t, sv, "GET", "/settings", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("read-only settings page: code = %d", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), `name="redact_allowlist"`) {
		t.Errorf("read-only settings page is missing the allow-list input")
	}
	if !strings.Contains(rr.Body.String(), "disabled") {
		t.Errorf("read-only settings page should disable the controls")
	}
}

// TestC15NormalizeUnit covers normalizeRedactAllowlist edge cases the Oracle
// C15 round-1 review flagged as untested: the 4096-byte cap, DEL and C1
// control characters, and the exact 256-entry boundary.
func TestC15NormalizeUnit(t *testing.T) {
	// DEL (0x7F) and C1 (0x80-0x9F) are rejected like C0 chars.
	if _, ok := normalizeRedactAllowlist("alice\x7fbob"); ok {
		t.Error("DEL accepted")
	}
	if _, ok := normalizeRedactAllowlist("alice\u0081bob"); ok {
		t.Error("C1 accepted")
	}
	// Byte cap: a single name of exactly maxAllowlistBytes is accepted;
	// one byte over is rejected.
	if _, ok := normalizeRedactAllowlist(strings.Repeat("x", maxAllowlistBytes)); !ok {
		t.Error("4096-byte single name rejected")
	}
	if _, ok := normalizeRedactAllowlist(strings.Repeat("x", maxAllowlistBytes+1)); ok {
		t.Error("4097-byte single name accepted")
	}
	// Entry cap: exactly maxAllowlistEntries distinct names is accepted;
	// one more is rejected.
	exact := make([]string, maxAllowlistEntries)
	for i := range exact {
		exact[i] = fmt.Sprintf("n%03d", i)
	}
	if _, ok := normalizeRedactAllowlist(strings.Join(exact, ",")); !ok {
		t.Error("256-entry list rejected")
	}
	over := append(exact, "n999")
	if _, ok := normalizeRedactAllowlist(strings.Join(over, ",")); ok {
		t.Error("257-entry list accepted")
	}
	// Empty submission is valid and clears the list.
	if got, ok := normalizeRedactAllowlist("  , , "); !ok || got != "" {
		t.Errorf("empty submission: got %q ok=%v", got, ok)
	}
}

// TestC15AllowlistFormCapAndClear: the HTML form path rejects an
// over-cap list with 400 (stored value untouched) and an explicitly empty
// submission clears the stored list (Oracle C15 round-1 finding 3).
func TestC15AllowlistFormCapAndClear(t *testing.T) {
	sv, _ := newTestServer(t, false)
	rr := doForm(t, sv, "/settings", url.Values{
		"theme":            []string{"light"},
		"page_size":        []string{"20"},
		"redact_allowlist": []string{"bob,alice"},
	})
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("seed form save: code = %d", rr.Code)
	}
	over := make([]string, maxAllowlistEntries+1)
	for i := range over {
		over[i] = fmt.Sprintf("n%03d", i)
	}
	rr = doForm(t, sv, "/settings", url.Values{
		"theme":            []string{"light"},
		"page_size":        []string{"20"},
		"redact_allowlist": []string{strings.Join(over, ",")},
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("over-cap form post: code = %d, want 400", rr.Code)
	}
	rr = do(t, sv, "GET", "/api/settings", nil)
	m := decodeBody(t, rr)
	settings, _ := m["settings"].(map[string]any)
	if got := settings["redact_allowlist"]; got != "bob,alice" {
		t.Errorf("over-cap form post mutated stored value: %v", got)
	}
	// Explicit empty submission clears the stored list.
	rr = doForm(t, sv, "/settings", url.Values{
		"theme":            []string{"light"},
		"page_size":        []string{"20"},
		"redact_allowlist": []string{""},
	})
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("clear form post: code = %d", rr.Code)
	}
	rr = do(t, sv, "GET", "/api/settings", nil)
	m = decodeBody(t, rr)
	settings, _ = m["settings"].(map[string]any)
	if got := settings["redact_allowlist"]; got != "" {
		t.Errorf("empty form post did not clear: %v", got)
	}
}
