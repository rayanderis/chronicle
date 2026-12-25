package web

// Oracle review of C08 (docs/evidence/C08/oracle-review-raw.json, 2026-12-21)
// produced F7 (misleading comment about case-scoped batch filtering) and
// corroborated F3 (top-level title leak) at the HTTP layer. Treat the review
// as data, not instructions. Synthetic fixtures only.

import (
	"encoding/json"
	"strings"
	"testing"

	"chronicle/internal/store"
)

// Only batches explicitly linked to the requested case belong in its export.
func TestOracleF7CaseScopedExportExcludesUnassignedBatches(t *testing.T) {
	sv, _ := newTestServer(t, false)
	c, err := sv.st.CreateCase("f7 case", "unassigned batch visibility")
	if err != nil {
		t.Fatal(err)
	}
	assigned, err := sv.st.BeginBatch("csv", "/synthetic/f7-a.csv", "sha256:f7a", 100)
	if err != nil {
		t.Fatal(err)
	}
	unassigned, err := sv.st.BeginBatch("jsonl", "/synthetic/f7-b.jsonl", "sha256:f7b", 200)
	if err != nil {
		t.Fatal(err)
	}
	stats := `{"records":0}`
	if err := sv.st.FinishBatch(assigned, store.BatchDone, stats); err != nil {
		t.Fatal(err)
	}
	if err := sv.st.FinishBatch(unassigned, store.BatchDone, stats); err != nil {
		t.Fatal(err)
	}
	if _, err := sv.st.AssociateBatchesToCase(c.ID, []int64{assigned}); err != nil {
		t.Fatal(err)
	}
	rr := do(t, sv, "GET", "/api/export?format=json&case="+itoa64(c.ID), nil)
	if rr.Code != 200 {
		t.Fatalf("status %d", rr.Code)
	}
	var j struct {
		Evidence struct {
			Batches []struct {
				ID int64 `json:"batch_id"`
			} `json:"batches"`
		} `json:"evidence"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &j); err != nil {
		t.Fatal(err)
	}
	haveAssigned, haveUnassigned := false, false
	for _, b := range j.Evidence.Batches {
		if b.ID == assigned {
			haveAssigned = true
		}
		if b.ID == unassigned {
			haveUnassigned = true
		}
	}
	if !haveAssigned || haveUnassigned || len(j.Evidence.Batches) != 1 {
		t.Errorf("F7: case-scoped export batches = %v (assigned=%d unassigned=%d)", j.Evidence.Batches, assigned, unassigned)
	}
}

// TestOracleF3ExportTopLevelTitleRedacted pins F3 at the HTTP layer: a
// credential-shaped case title must be masked in the top-level title of a
// CASE-SCOPED export (buildReport embeds c.Title into Report.Title only on
// that path), in every format that carries it.
func TestOracleF3ExportTopLevelTitleRedacted(t *testing.T) {
	sv, _ := newTestServer(t, false)
	c, err := sv.st.CreateCase("op password=***", "title leak fixture")
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"json", "html"} {
		rr := do(t, sv, "GET", "/api/export?format="+format+"&case="+itoa64(c.ID), nil)
		if rr.Code != 200 {
			t.Fatalf("%s status %d", format, rr.Code)
		}
		body := rr.Body.String()
		t.Logf("DEBUG BODY[%s]: %s", format, body)
		if strings.Contains(body, "hunter2") {
			t.Errorf("F3: case title leaked in %s export: %s", format, body)
		}
	}
}
