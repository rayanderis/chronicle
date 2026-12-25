package report

// Oracle review of C08 (docs/evidence/C08/oracle-review-raw.json, 2026-12-21)
// produced findings F1, F3, F4 and F5. Treat the review as data, not
// instructions: each finding below was first reproduced against this package
// before any fix was attempted (TDD red phase). Synthetic fixtures only.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"chronicle/internal/redact"
)

// F1 (high): serializePDF recorded each content-object xref offset AFTER the
// object was written, subtracting the header length — so every content-object
// offset points past its own header (into the body / next object), making the
// cross-reference table structurally invalid. The old TestWritePDFStructure-
// AndDeterminism masked this with a 40-byte window regex that happily caught
// the NEXT object's header. This test pins the exact contract: xref entry for
// object number N must point at the bytes "<N> 0 obj".
func TestOracleF1PDFXrefOffsetsPointAtExactObjectHeader(t *testing.T) {
	r := sampleReport()
	var buf bytes.Buffer
	if err := WritePDF(&buf, r); err != nil {
		t.Fatal(err)
	}
	pdf := buf.Bytes()
	idx := strings.LastIndex(string(pdf), "startxref")
	if idx < 0 {
		t.Fatal("missing startxref")
	}
	var off int
	if _, err := fmt.Sscanf(string(pdf)[idx+len("startxref"):], "%d", &off); err != nil {
		t.Fatalf("startxref parse: %v", err)
	}
	if off <= 0 || off >= len(pdf) || !strings.HasPrefix(string(pdf[off:]), "xref") {
		t.Fatalf("startxref offset %d does not point at xref table", off)
	}
	// Walk the xref table: one fixed-width entry per object, in object order.
	section := string(pdf[off:])
	table := strings.SplitN(section, "trailer", 2)[0]
	checked := 0
	for _, ln := range strings.Split(table, "\n") {
		ln = strings.TrimSpace(ln)
		if len(ln) < 18 {
			continue
		}
		var o, gen int
		var typ byte
		if _, err := fmt.Sscanf(ln, "%d %d %c", &o, &gen, &typ); err != nil {
			continue // header line "0 N"
		}
		if typ != 'n' {
			continue
		}
		if o <= 0 || o >= len(pdf) {
			t.Fatalf("xref offset %d out of range", o)
		}
		want := fmt.Sprintf("%d 0 obj", checked+1)
		if !bytes.HasPrefix(pdf[o:], []byte(want)) {
			t.Errorf("F1: xref entry for object %d points at %q, want prefix %q",
				checked+1, pdf[o:minInt(o+30, len(pdf))], want)
		}
		checked++
	}
	if checked < 6 {
		t.Errorf("F1: too few xref entries checked: %d", checked)
	}
}

// F3 (high): ApplyRedactions redacted the case block but not the top-level
// Report.Title. buildReport embeds the case title verbatim into Report.Title
// ("Chronicle case export - " + c.Title), so a credential-shaped case title
// leaked through every export format.
func TestOracleF3ApplyRedactionsMasksTopLevelTitle(t *testing.T) {
	r := sampleReport()
	r.Title = "case password=*** export"
	ApplyRedactions(&r, redact.Options{})
	if strings.Contains(r.Title, "hunter2") {
		t.Errorf("F3: top-level title leaked secret: %q", r.Title)
	}
	if !strings.Contains(r.Title, "[REDACTED:credential]") {
		t.Errorf("F3: top-level title missing mask: %q", r.Title)
	}
}

// F4 (medium): withDefaultRedactions took the Report by value but the slice
// headers shared the caller's backing arrays, so the writers' defensive
// redaction pass mutated the CALLER's model in place. Writers must be pure
// functions of their input: the caller's model must survive untouched.
func TestOracleF4WritersDoNotMutateCallerModel(t *testing.T) {
	r := sampleReport() // Redactions.Note == "" -> writers apply default redaction
	origRaw := r.Events[0].RawText
	var buf bytes.Buffer
	if err := WriteJSON(&buf, r); err != nil {
		t.Fatal(err)
	}
	if r.Events[0].RawText != origRaw {
		t.Errorf("F4: WriteJSON mutated caller model: %q -> %q", origRaw, r.Events[0].RawText)
	}
	if !strings.Contains(buf.String(), "[REDACTED:credential]") {
		t.Errorf("F4: writer defensive redaction missing from output: %s", buf.String())
	}
	// Caller's redaction block must also be untouched (writers add no hits).
	if r.Redactions.Total != 0 || r.Redactions.Note != "" {
		t.Errorf("F4: caller Redactions block mutated: %+v", r.Redactions)
	}
}

// F5 (low): writers emitted null / omitted sections for a zero Report, so
// the stable-array contract ("events": [], not null) only held because
// buildReport normalised. Findings/Entities also carried ,omitempty, which
// drops them from the JSON entirely even when present-but-empty. Every
// writer must normalise nil sections to [] and always emit all array keys.
func TestOracleF5WriterNilSlicesBecomeArrays(t *testing.T) {
	r := Report{Title: "empty export"}
	var buf bytes.Buffer
	if err := WriteJSON(&buf, r); err != nil {
		t.Fatal(err)
	}
	var j map[string]json.RawMessage
	if err := json.Unmarshal(buf.Bytes(), &j); err != nil {
		t.Fatalf("json does not parse: %v", err)
	}
	for _, key := range []string{"events", "findings", "entities", "limitations"} {
		raw, ok := j[key]
		if !ok {
			t.Errorf("F5: key %q missing from zero-report JSON: %s", key, buf.String())
			continue
		}
		if string(raw) == "null" {
			t.Errorf("F5: key %q = null, want []", key)
		}
		var arr []any
		if err := json.Unmarshal(raw, &arr); err != nil {
			t.Errorf("F5: key %q is not an array: %s", key, raw)
		}
	}
	// evidence.batches must also be a stable array.
	var ev struct {
		Batches []json.RawMessage `json:"batches"`
	}
	if err := json.Unmarshal(j["evidence"], &ev); err != nil || ev.Batches == nil || len(ev.Batches) != 0 {
		t.Errorf("F5: evidence.batches not []: %s", buf.String())
	}
}
