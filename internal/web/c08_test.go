package web

import (
	"encoding/csv"
	"encoding/json"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"chronicle/internal/store"
)

// c08HexToken is a synthetic 64-hex value (entropy-rule target). It is
// fixture data, not a real secret.
const c08HexToken = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"

// c08Seed creates a synthetic case, one finished import batch and three
// events: one credential-shaped raw_text, one entropy-token raw_text and one
// plain row. All data is fictional (plan C09 policy).
func c08Seed(t *testing.T, sv *Server) int64 {
	t.Helper()
	c, err := sv.st.CreateCase("c08 export case", "C08 export test case")
	if err != nil {
		t.Fatalf("CreateCase: %v", err)
	}
	batchID, err := sv.st.BeginBatch("csv", "/synthetic/c08.csv", "sha256:c08web", 4096)
	if err != nil {
		t.Fatalf("BeginBatch: %v", err)
	}
	base := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)
	events := []store.Event{
		{
			OccurredAt:    base.Format("2006-01-02T15:04:05.000000000Z"),
			TimePrecision: "second",
			Kind:          "auth",
			Actor:         "alice",
			Action:        "login",
			Outcome:       "success",
			RawText:       "login user=alice password=hunter2 from 10.0.0.5 on web-01",
			SourceLocator: "line:1",
			ContentHash:   "c08-hash-1",
			Entities: []store.EntityRef{
				{Type: "host", Name: "web-01", Role: "host"},
				{Type: "account", Name: "alice", Role: "account"},
			},
		},
		{
			OccurredAt:    base.Add(time.Minute).Format("2006-01-02T15:04:05.000000000Z"),
			TimePrecision: "second",
			Kind:          "web",
			Actor:         "bob",
			Action:        "GET /admin",
			Outcome:       "403",
			RawText:       "session resumed from " + c08HexToken + " denied",
			SourceLocator: "line:2",
			ContentHash:   "c08-hash-2",
			Entities:      []store.EntityRef{{Type: "account", Name: "bob", Role: "account"}},
		},
		{
			OccurredAt:    base.Add(2 * time.Minute).Format("2006-01-02T15:04:05.000000000Z"),
			TimePrecision: "second",
			Kind:          "db",
			Actor:         "bob",
			Action:        "read",
			Outcome:       "success",
			RawText:       "read db-01 by bob",
			SourceLocator: "line:3",
			ContentHash:   "c08-hash-3",
			Entities:      []store.EntityRef{{Type: "host", Name: "db-01", Role: "host"}},
		},
	}
	results, err := sv.st.LoadEvents(batchID, "sha256:c08web", events, nil)
	if err != nil {
		t.Fatalf("LoadEvents: %v", err)
	}
	for _, res := range results {
		if res.Status != store.RecordOK {
			t.Fatalf("LoadEvents status = %q, want %q", res.Status, store.RecordOK)
		}
	}
	stats := `{"parsed":3,"loaded":3,"duplicates":0,"quarantined":0,"truncated":0}`
	if err := sv.st.FinishBatch(batchID, store.BatchDone, stats); err != nil {
		t.Fatalf("FinishBatch: %v", err)
	}
	if _, err := sv.st.AssociateBatchesToCase(c.ID, []int64{batchID}); err != nil {
		t.Fatalf("AssociateBatchesToCase: %v", err)
	}
	return c.ID
}

// TestExportFormatsAllGreen exercises every C08 export format end to end
// (plan §10): correct content type, redaction applied at export time, and
// the redactions/evidence/limitations sections present.
func TestExportFormatsAllGreen(t *testing.T) {
	sv, _ := newTestServer(t, false)
	caseID := c08Seed(t, sv)

	// JSON.
	rr := do(t, sv, "GET", "/api/export?format=json&case="+itoa64(caseID), nil)
	if rr.Code != 200 {
		t.Fatalf("json export: code = %d, body = %s", rr.Code, rr.Body.String())
	}
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("json export content-type = %q", ct)
	}
	var j map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &j); err != nil {
		t.Fatalf("json export does not parse: %v", err)
	}
	for _, key := range []string{"title", "generated_at", "redactions", "events", "evidence", "limitations"} {
		if _, ok := j[key]; !ok {
			t.Fatalf("json export missing section %q: %v", key, j)
		}
	}
	events, _ := j["events"].([]any)
	if len(events) != 3 {
		t.Fatalf("json export events = %d, want 3", len(events))
	}
	joined := rr.Body.String()
	if !strings.Contains(joined, "[REDACTED:credential]") {
		t.Fatalf("json export missing credential redaction marker")
	}
	if strings.Contains(joined, "hunter2") {
		t.Fatalf("json export leaked the synthetic password")
	}
	if !strings.Contains(joined, "[REDACTED:entropy]") || strings.Contains(joined, c08HexToken) {
		t.Fatalf("json export entropy token not redacted")
	}
	if strings.Contains(joined, "sha256:c08web") == false {
		// The evidence appendix must carry the batch provenance.
		t.Fatalf("json export evidence appendix missing source sha")
	}

	// CSV: uniform RFC 4180 table, 13 columns, parseable by encoding/csv.
	rr = do(t, sv, "GET", "/api/export?format=csv&case="+itoa64(caseID), nil)
	if rr.Code != 200 {
		t.Fatalf("csv export: code = %d", rr.Code)
	}
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/csv") {
		t.Fatalf("csv export content-type = %q", ct)
	}
	rows, err := csv.NewReader(strings.NewReader(rr.Body.String())).ReadAll()
	if err != nil {
		t.Fatalf("csv export does not parse: %v (body: %s)", err, rr.Body.String())
	}
	if len(rows) < 4 {
		t.Fatalf("csv export rows = %d, want >= 4", len(rows))
	}
	for i, row := range rows {
		if len(row) != 13 {
			t.Fatalf("csv row %d has %d fields, want 13", i, len(row))
		}
	}
	csvBody := rr.Body.String()
	if !strings.Contains(csvBody, "[REDACTED:credential]") || strings.Contains(csvBody, "hunter2") {
		t.Fatalf("csv export redaction wrong")
	}

	// HTML: semantic, escaped, no scripts, carries the redactions section.
	rr = do(t, sv, "GET", "/api/export?format=html&case="+itoa64(caseID), nil)
	if rr.Code != 200 {
		t.Fatalf("html export: code = %d", rr.Code)
	}
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("html export content-type = %q", ct)
	}
	htmlBody := rr.Body.String()
	if !strings.Contains(htmlBody, "Redactions applied") {
		t.Fatalf("html export missing Redactions applied section")
	}
	if strings.Contains(htmlBody, "<script") || strings.Contains(htmlBody, "hunter2") {
		t.Fatalf("html export unsafe")
	}

	// PDF: structural header, deterministic bytes for identical models.
	rr = do(t, sv, "GET", "/api/export?format=pdf&case="+itoa64(caseID), nil)
	if rr.Code != 200 {
		t.Fatalf("pdf export: code = %d", rr.Code)
	}
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/pdf") {
		t.Fatalf("pdf export content-type = %q", ct)
	}
	pdfBody := rr.Body.String()
	if !strings.HasPrefix(pdfBody, "%PDF-1.4") {
		t.Fatalf("pdf export missing PDF header")
	}
	if !strings.Contains(pdfBody, "startxref") || !strings.Contains(pdfBody, "trailer") {
		t.Fatalf("pdf export missing xref/trailer")
	}
	if strings.Contains(pdfBody, "hunter2") {
		t.Fatalf("pdf export leaked the synthetic password")
	}
}

func itoa64(n int64) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// TestC08StrictRedactionE2E verifies settings.redact_strict toggles R3
// entity-name masking at export time via the JSON API and the HTML form
// path, and that invalid values are rejected without being persisted.
func TestC08StrictRedactionE2E(t *testing.T) {
	sv, _ := newTestServer(t, false)
	caseID := c08Seed(t, sv)
	target := "/api/export?format=json&case=" + itoa64(caseID)

	// Default: strict off -> entity names pass through.
	rr := do(t, sv, "GET", target, nil)
	if rr.Code != 200 {
		t.Fatalf("export: code = %d, body = %s", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), "[REDACTED:entity]") {
		t.Errorf("strict off: unexpected entity masking in export")
	}
	if !strings.Contains(rr.Body.String(), `"name": "bob"`) {
		t.Errorf(`strict off: entity name bob should pass through, got %s`, rr.Body.String())
	}

	// API: invalid value -> 400 and nothing persisted.
	rr = do(t, sv, "POST", "/api/settings", map[string]any{"redact_strict": "bogus"})
	if rr.Code != 400 {
		t.Fatalf("api bogus redact_strict: code = %d, body = %s", rr.Code, rr.Body.String())
	}
	rr = do(t, sv, "GET", target, nil)
	if strings.Contains(rr.Body.String(), "[REDACTED:entity]") {
		t.Errorf("invalid value must not enable strict mode")
	}

	// API: on (case-insensitive) -> entity names masked at export time.
	rr = do(t, sv, "POST", "/api/settings", map[string]any{"redact_strict": "ON"})
	if rr.Code != 200 {
		t.Fatalf("api redact_strict on: code = %d, body = %s", rr.Code, rr.Body.String())
	}
	rr = do(t, sv, "GET", target, nil)
	if !strings.Contains(rr.Body.String(), "[REDACTED:entity]") {
		t.Errorf("strict on: entity masking missing, got %s", rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), `"name": "bob"`) {
		t.Errorf(`strict on: entity name bob should be masked, got %s`, rr.Body.String())
	}

	// Form path: unchecked submission turns strict back off.
	rr = doForm(t, sv, "/settings", url.Values{"theme": []string{"light"}, "page_size": []string{"20"}})
	if rr.Code != 303 {
		t.Fatalf("form save: code = %d", rr.Code)
	}
	rr = do(t, sv, "GET", target, nil)
	if strings.Contains(rr.Body.String(), "[REDACTED:entity]") {
		t.Errorf("form unchecked must disable strict mode")
	}

	// Form path: checked submission turns strict on.
	rr = doForm(t, sv, "/settings", url.Values{"theme": []string{"light"}, "page_size": []string{"20"}, "redact_strict": []string{"on"}})
	if rr.Code != 303 {
		t.Fatalf("form save checked: code = %d", rr.Code)
	}
	rr = do(t, sv, "GET", target, nil)
	if !strings.Contains(rr.Body.String(), "[REDACTED:entity]") {
		t.Errorf("form checked must enable strict mode")
	}

	// The settings page echoes the stored state (checkbox checked).
	rr = do(t, sv, "GET", "/settings", nil)
	if rr.Code != 200 {
		t.Fatalf("settings page: code = %d", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), `name="redact_strict" value="on" checked`) {
		t.Errorf(`settings page missing checked redact_strict checkbox`)
	}
}

// TestC08ExportAuditAndPreservation verifies every export appends exactly
// one audit row and that export-time masking never mutates stored rows
// (preservation wins, plan D-5).
func TestC08ExportAuditAndPreservation(t *testing.T) {
	sv, _ := newTestServer(t, false)
	caseID := c08Seed(t, sv)

	countExports := func() int {
		entries, err := sv.st.ListAudit(1000)
		if err != nil {
			t.Fatalf("ListAudit: %v", err)
		}
		n := 0
		for _, e := range entries {
			if e.Action == "export.report" {
				n++
			}
		}
		return n
	}

	before := countExports()
	rr := do(t, sv, "GET", "/api/export?format=json&case="+itoa64(caseID), nil)
	if rr.Code != 200 {
		t.Fatalf("export: code = %d, body = %s", rr.Code, rr.Body.String())
	}
	if after := countExports(); after != before+1 {
		t.Errorf("audit rows after one export = %d, want %d", after, before+1)
	}
	// The audit detail names the format and case.
	entries, err := sv.st.ListAudit(1000)
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	var found bool
	for _, e := range entries {
		if e.Action == "export.report" &&
			strings.Contains(e.DetailJSON, `"format":"json"`) &&
			strings.Contains(e.DetailJSON, itoa64(caseID)) {
			found = true
		}
	}
	if !found {
		t.Errorf("no audit row carries format=json and the case id")
	}

	// Preservation: with strict on, exports mask but stored rows keep the
	// synthetic credential verbatim.
	rr = do(t, sv, "POST", "/api/settings", map[string]any{"redact_strict": "on"})
	if rr.Code != 200 {
		t.Fatalf("api strict on: code = %d", rr.Code)
	}
	rr = do(t, sv, "GET", "/api/export?format=csv&case="+itoa64(caseID), nil)
	if rr.Code != 200 {
		t.Fatalf("csv export: code = %d, body = %s", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), "hunter2") {
		t.Errorf("csv export leaked the synthetic password")
	}
	evs, err := sv.st.ListEvents(store.EventFilter{CaseID: &caseID, Limit: 100})
	if err != nil {
		t.Fatalf("ListEvents: %v", err)
	}
	var kept int
	for _, ev := range evs {
		if strings.Contains(ev.RawText, "password=hunter2") {
			kept++
		}
	}
	if kept != 1 {
		t.Errorf("stored rows with the verbatim credential = %d, want 1 (preservation)", kept)
	}
}

// TestC08ExportReadOnlyToleratesAuditWrite verifies that in read-only mode
// an export still succeeds even though the audit append is rejected.
func TestC08ExportReadOnlyToleratesAuditWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ro.db")
	svRW, _ := newTestServerAt(t, path, false)
	caseID := c08Seed(t, svRW)
	svRO, _ := newTestServerAt(t, path, true)

	before := func() int {
		entries, err := svRO.st.ListAudit(1000)
		if err != nil {
			t.Fatalf("ListAudit: %v", err)
		}
		n := 0
		for _, e := range entries {
			if e.Action == "export.report" {
				n++
			}
		}
		return n
	}()
	rr := do(t, svRO, "GET", "/api/export?format=json&case="+itoa64(caseID), nil)
	if rr.Code != 200 {
		t.Fatalf("RO export: code = %d, body = %s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "Redactions applied") &&
		!strings.Contains(rr.Body.String(), "redactions") {
		t.Errorf("RO export missing redaction section")
	}
	if after := before2(svRO); after != before {
		t.Errorf("RO export wrote audit rows: %d -> %d", before, after)
	}
}

func before2(sv *Server) int {
	entries, err := sv.st.ListAudit(1000)
	if err != nil {
		return -1
	}
	n := 0
	for _, e := range entries {
		if e.Action == "export.report" {
			n++
		}
	}
	return n
}

// TestExportEmptyCaseJSONArray pins the JSON export contract for a case
// with no events: "events" must serialize as [] (stable array), never
// null, so consumers can iterate without a nil check.
func TestExportEmptyCaseJSONArray(t *testing.T) {
	sv, _ := newTestServer(t, false)
	c, err := sv.st.CreateCase("empty case", "no events attached")
	if err != nil {
		t.Fatalf("CreateCase: %v", err)
	}
	rr := do(t, sv, "GET", "/api/export?format=json&case="+itoa64(c.ID), nil)
	if rr.Code != 200 {
		t.Fatalf("export: code = %d, body = %s", rr.Code, rr.Body.String())
	}
	var j map[string]json.RawMessage
	if err := json.Unmarshal(rr.Body.Bytes(), &j); err != nil {
		t.Fatalf("json does not parse: %v", err)
	}
	raw, ok := j["events"]
	if !ok {
		t.Fatalf("events key missing from export: %s", rr.Body.String())
	}
	if string(raw) == "null" {
		t.Fatalf("events = null, want [] (stable array contract)")
	}
	var arr []any
	if err := json.Unmarshal(raw, &arr); err != nil {
		t.Fatalf("events is not a JSON array: %v", err)
	}
	if len(arr) != 0 {
		t.Fatalf("events = %d entries, want 0", len(arr))
	}
}

// TestC08StrictExportRejectsIncompleteEntityDictionary pins the Oracle
// maintenance hardening: when the entity population exceeds
// maxReportEntities, a strict-mode export must be rejected rather than
// silently truncating the dictionary, while the non-strict export still
// succeeds (truncated to the cap).
func TestC08StrictExportRejectsIncompleteEntityDictionary(t *testing.T) {
	sv, _ := newTestServer(t, false)
	c, err := sv.st.CreateCase("c08 overflow case", "entity dictionary overflow")
	if err != nil {
		t.Fatalf("CreateCase: %v", err)
	}
	batchID, err := sv.st.BeginBatch("csv", "/synthetic/c08overflow.csv", "sha256:c08overflow", 4096)
	if err != nil {
		t.Fatalf("BeginBatch: %v", err)
	}
	base := time.Date(2026, 4, 2, 0, 0, 0, 0, time.UTC)
	n := 10000 + 1 // maxReportEntities is function-local in c08.go; keep this literal in sync with the cap
	events := make([]store.Event, 0, n)
	for i := 0; i < n; i++ {
		events = append(events, store.Event{
			OccurredAt:    base.Add(time.Duration(i) * time.Second).Format("2006-01-02T15:04:05.000000000Z"),
			TimePrecision: "second",
			Kind:          "auth",
			Actor:         "overflow",
			Action:        "login",
			Outcome:       "success",
			RawText:       "synthetic overflow row " + itoa64(int64(i)),
			SourceLocator: "line:" + itoa64(int64(i)),
			ContentHash:   "c08-overflow-hash-" + itoa64(int64(i)),
			Entities:      []store.EntityRef{{Type: "account", Name: "overflow-" + itoa64(int64(i)), Role: "account"}},
		})
	}
	results, err := sv.st.LoadEvents(batchID, "sha256:c08overflow", events, nil)
	if err != nil {
		t.Fatalf("LoadEvents: %v", err)
	}
	for _, res := range results {
		if res.Status != store.RecordOK {
			t.Fatalf("LoadEvents status = %q, want %q", res.Status, store.RecordOK)
		}
	}
	stats := `{"parsed":` + itoa64(int64(n)) + `,"loaded":` + itoa64(int64(n)) + `,"duplicates":0,"quarantined":0,"truncated":0}`
	if err := sv.st.FinishBatch(batchID, store.BatchDone, stats); err != nil {
		t.Fatalf("FinishBatch: %v", err)
	}
	if _, err := sv.st.AssociateBatchesToCase(c.ID, []int64{batchID}); err != nil {
		t.Fatalf("AssociateBatchesToCase: %v", err)
	}

	target := "/api/export?format=json&case=" + itoa64(c.ID)

	// Non-strict: dictionary truncated to the cap, export succeeds.
	rr := do(t, sv, "GET", target, nil)
	if rr.Code != 200 {
		t.Fatalf("non-strict export: code = %d, body = %s", rr.Code, rr.Body.String())
	}

	// Strict: incomplete dictionary is rejected, not silently truncated.
	rr = do(t, sv, "POST", "/api/settings", map[string]any{"redact_strict": "on"})
	if rr.Code != 200 {
		t.Fatalf("api redact_strict on: code = %d, body = %s", rr.Code, rr.Body.String())
	}
	rr = do(t, sv, "GET", target, nil)
	if rr.Code != 500 { // http.StatusInternalServerError; literal avoids new import
		t.Fatalf("strict export with %d entities: code = %d, want 500", n, rr.Code)
	}
}
