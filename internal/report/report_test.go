package report

// C08 TDD: the four export formats render from ONE view model; redaction is
// applied to the model at export time; evidence appendix + limitations are
// present in every format; PDF bytes are deterministic.

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"chronicle/internal/redact"
)

func sampleReport() Report {
	return Report{
		Title:       "Chronicle case export - synthetic",
		GeneratedAt: "2026-12-21T00:00:00Z",
		Case:        &CaseBlock{ID: 1, Title: "Operation Fake Net", Status: "open", Summary: "synthetic case", OpenedAt: "2026-12-20T00:00:00Z"},
		Events: []EventBlock{
			{ID: 1, OccurredAt: "2026-12-20T10:00:00Z", Precision: "second", Kind: "auth", Actor: "alice", Action: "login", Outcome: "success", RawText: `login user=alice password=hunter2 from 10.0.0.5`, Locator: "line:1", BatchID: 1, ContentHash: "abc123"},
			{ID: 2, OccurredAt: "2026-12-20T10:01:00Z", Precision: "second", Kind: "web", Actor: "bob", Action: "GET /admin", Outcome: "403", RawText: `token=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 denied`, Locator: "line:2", BatchID: 1, ContentHash: "def456"},
		},
		Findings: []FindingBlock{{ID: 1, CaseID: 1, Title: "correlation: repeated failures", Detail: "3 events", Confidence: "high", CreatedAt: "2026-12-20T12:00:00Z"}},
		Entities: []EntityBlock{{ID: 1, CaseID: nil, Type: "account", Name: "alice", FirstSeen: "2026-12-20T10:00:00Z", LastSeen: "2026-12-20T10:00:00Z", ContentHash: "h1"}},
		Evidence: EvidenceBlock{Batches: []BatchBlock{
			{ID: 1, Format: "csv", SourceSHA256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", Status: "done", Bytes: 100, RecordCount: 2, EventCount: 2},
		}},
		Limitations: []string{"redaction applies at export time only"},
	}
}

func TestApplyRedactionsMasksSecrets(t *testing.T) {
	r := sampleReport()
	ApplyRedactions(&r, redact.Options{})
	joined := strings.Join([]string{r.Events[0].RawText, r.Events[1].RawText}, "\n")
	if strings.Contains(joined, "hunter2") {
		t.Errorf("credential value leaked: %q", joined)
	}
	if !strings.Contains(joined, "[REDACTED:credential]") {
		t.Errorf("no credential mask: %q", joined)
	}
	if strings.Contains(joined, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") {
		t.Errorf("entropy token leaked in raw_text: %q", joined)
	}
	// Evidence sha256 must NOT be masked (provenance identifier, not free text).
	if r.Evidence.Batches[0].SourceSHA256 != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Errorf("evidence sha256 was masked: %q", r.Evidence.Batches[0].SourceSHA256)
	}
	if r.Redactions.Total < 2 {
		t.Errorf("want >=2 redaction hits recorded, got %+v", r.Redactions)
	}
}

func TestApplyRedactionsStrictEntities(t *testing.T) {
	r := sampleReport()
	ApplyRedactions(&r, redact.Options{Strict: true, EntityNames: []string{"alice"}, Allowlist: map[string]bool{}})
	if strings.Contains(r.Events[0].RawText, "alice") {
		t.Errorf("strict mode leaked entity name: %q", r.Events[0].RawText)
	}
	if !strings.Contains(r.Events[0].RawText, "[REDACTED:entity]") {
		t.Errorf("strict mode missing entity mask: %q", r.Events[0].RawText)
	}
}

func TestWriteJSONCanonical(t *testing.T) {
	r := sampleReport()
	var b1, b2 bytes.Buffer
	if err := WriteJSON(&b1, r); err != nil {
		t.Fatal(err)
	}
	if err := WriteJSON(&b2, r); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b1.Bytes(), b2.Bytes()) {
		t.Fatalf("JSON not canonical:\n%s\n%s", b1.String(), b2.String())
	}
	var back Report
	if err := json.Unmarshal(b1.Bytes(), &back); err != nil {
		t.Fatalf("round-trip: %v", err)
	}
	if back.Title != r.Title || len(back.Events) != 2 || len(back.Limitations) != 1 {
		t.Errorf("round-trip mismatch: %+v", back)
	}
	for _, key := range []string{`"redactions"`, `"evidence"`, `"limitations"`} {
		if !strings.Contains(b1.String(), key) {
			t.Errorf("required section %s missing from JSON", key)
		}
	}
}

func TestWriteCSVRFC4180(t *testing.T) {
	r := sampleReport()
	r.Events[0].RawText = "has,comma and \"quote\" and\nnewline"
	var b bytes.Buffer
	if err := WriteCSV(&b, r); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(strings.NewReader(b.String())).ReadAll()
	if err != nil {
		t.Fatalf("CSV parse: %v (body: %q)", err, b.String())
	}
	if len(rows) < 4 {
		t.Fatalf("want header+events+sections, got %d rows: %v", len(rows), rows)
	}
	if rows[0][0] != "id" || rows[0][1] != "occurred_at" {
		t.Errorf("events header wrong: %v", rows[0])
	}
	found := false
	for _, row := range rows {
		if len(row) > 9 && row[9] == r.Events[0].RawText {
			found = true
		}
	}
	if !found {
		t.Errorf("raw_text with comma/quote/newline did not round-trip: %q", b.String())
	}
	joined := b.String()
	if !strings.Contains(joined, "batch_id") || !strings.Contains(joined, "source_sha256") {
		t.Errorf("evidence section missing: %s", joined)
	}
	if !strings.Contains(joined, "limitation") {
		t.Errorf("limitations section missing: %s", joined)
	}
}

func TestWriteHTMLEscapesAndSections(t *testing.T) {
	r := sampleReport()
	r.Events[0].RawText = `<script>alert(1)</script> password=hunter2`
	var b bytes.Buffer
	if err := WriteHTML(&b, r); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if strings.Contains(out, "<script>") {
		t.Errorf("HTML injection not escaped: %s", out)
	}
	if !strings.Contains(out, "&lt;script&gt;") {
		t.Errorf("escaped script tag missing: %s", out)
	}
	for _, sec := range []string{"Redactions applied", "Evidence appendix", "Limitations"} {
		if !strings.Contains(out, sec) {
			t.Errorf("section %q missing from HTML", sec)
		}
	}
	if strings.Contains(out, "<style") || strings.Contains(out, "onclick") {
		t.Errorf("inline style/script in CSP-safe report: %s", out)
	}
}

var objHeaderRe = regexp.MustCompile(`(?m)^(\d+) 0 obj$`)

func TestWritePDFStructureAndDeterminism(t *testing.T) {
	r := sampleReport()
	var b1, b2 bytes.Buffer
	if err := WritePDF(&b1, r); err != nil {
		t.Fatal(err)
	}
	if err := WritePDF(&b2, r); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b1.Bytes(), b2.Bytes()) {
		t.Fatalf("PDF bytes not deterministic for identical model (%d vs %d bytes)", b1.Len(), b2.Len())
	}
	pdf := string(b1.Bytes())
	if !strings.HasPrefix(pdf, "%PDF-1.4") {
		t.Errorf("missing PDF header")
	}
	if !strings.Contains(pdf, "%%EOF") {
		t.Errorf("missing EOF marker")
	}
	// startxref must point at a real xref table.
	idx := strings.LastIndex(pdf, "startxref")
	if idx < 0 {
		t.Fatal("missing startxref")
	}
	var off int
	if _, err := fmt.Sscanf(pdf[idx+len("startxref"):], "%d", &off); err != nil {
		t.Fatalf("startxref parse: %v", err)
	}
	if off <= 0 || off >= len(pdf) || !strings.HasPrefix(pdf[off:], "xref") {
		t.Fatalf("startxref offset %d does not point at xref table", off)
	}
	// Every xref entry offset must point at "<num> 0 obj".
	xrefSection := pdf[off:]
	if strings.Index(xrefSection, "trailer") < 0 {
		t.Fatal("xref section missing trailer")
	}
	lines := strings.SplitN(xrefSection, "trailer", 2)[0]
	checked := 0
	for _, ln := range strings.Split(lines, "\n") {
		ln = strings.TrimSpace(ln)
		if len(ln) < 18 || ln[17] != 'n' {
			continue
		}
		var o int
		if _, err := fmt.Sscanf(ln, "%d", &o); err != nil {
			continue
		}
		if o <= 0 || o >= len(pdf) {
			t.Fatalf("xref offset %d out of range", o)
		}
		if !objHeaderRe.MatchString(pdf[o:min(o+40, len(pdf))]) {
			t.Errorf("xref offset %d does not point at an object header: %q", o, pdf[o:minInt(o+30, len(pdf))])
		}
		checked++
	}
	if checked < 5 {
		t.Errorf("too few xref entries checked: %d", checked)
	}
	if !strings.Contains(pdf, "Operation Fake Net") {
		t.Errorf("case title missing from PDF")
	}
	if !strings.Contains(pdf, "REDACTED") {
		t.Errorf("redaction marker missing from PDF")
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// TestWriterKeepsCallerRedactionBlock pins the exported redaction metadata:
// the writers' defensive default redaction must NOT clobber a Redactions
// block the caller already set (strict flag + per-rule counts). Otherwise
// every export reports strict:false and drops entity/entropy counts, even
// when strict masking was actually applied to the exported content.
func TestWriterKeepsCallerRedactionBlock(t *testing.T) {
	r := sampleReport()
	ApplyRedactions(&r, redact.Options{Strict: true, EntityNames: []string{"alice"}, Allowlist: map[string]bool{}})
	if !r.Redactions.Strict {
		t.Fatalf("caller block should report strict=true, got %+v", r.Redactions)
	}
	wantTotal := r.Redactions.Total
	var buf bytes.Buffer
	if err := WriteJSON(&buf, r); err != nil {
		t.Fatal(err)
	}
	var out struct {
		Redactions RedactionBlock `json:"redactions"`
	}
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !out.Redactions.Strict {
		t.Errorf("exported redactions.strict=false, want true (writer clobbered caller block)")
	}
	if out.Redactions.Total != wantTotal {
		t.Errorf("exported redactions.total=%d, want caller %d (writer clobbered counts)", out.Redactions.Total, wantTotal)
	}
}
