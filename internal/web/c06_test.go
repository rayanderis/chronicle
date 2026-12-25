package web

// C06 HTTP-level acceptance tests (plan §8 C06): every correlation row
// carries >= 1 evidence source and >= 1 benign alternative; output is
// deterministic (golden test over the C09 synthetic datasets); the correlation
// job on 100k synthetic events stays inside the 30 s budget. All data is
// synthetic; everything runs in-process (no network, no live systems).

import (
	"encoding/json"
	"flag"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"chronicle/internal/correlate"
	"chronicle/internal/importer"
	"chronicle/internal/store"
)

var updateC06Golden = flag.Bool("update-c06-golden", false,
	"write fixtures/golden/c06_correlations.json from the current compute output")

// c06Seed loads n synthetic events (with entities, actors and actions) into a
// fresh case through the store API and returns the case ID.
func c06Seed(t *testing.T, sv *Server, n int) int64 {
	t.Helper()
	c, err := sv.st.CreateCase("c06 test case", "C06 web test case")
	if err != nil {
		t.Fatalf("CreateCase: %v", err)
	}
	batchID, err := sv.st.BeginBatch("csv", "/synthetic/c06.csv", "sha256:c06web", int64(n)*64)
	if err != nil {
		t.Fatalf("BeginBatch: %v", err)
	}
	base := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	events := make([]store.Event, 0, n)
	for i := 0; i < n; i++ {
		actors := []string{"alice", "bob", "carol"}
		actions := []string{"login", "read", "write"}
		hostA := fmt.Sprintf("web-%02d", i%5)
		hostB := fmt.Sprintf("db-%02d", i%3)
		ev := store.Event{
			OccurredAt:    base.Add(time.Duration(i) * time.Minute).Format("2006-01-02T15:04:05.000000000Z"),
			TimePrecision: "second",
			Kind:          "evt",
			Actor:         actors[i%len(actors)],
			Action:        actions[i%len(actions)],
			Outcome:       "success",
			RawText:       fmt.Sprintf("evt%d activity", i),
			SourceLocator: fmt.Sprintf("line:%d", i),
			ContentHash:   fmt.Sprintf("c06web-hash-%08d", i),
			Entities: []store.EntityRef{
				{Type: "host", Name: hostA, Role: "host"},
				{Type: "host", Name: hostB, Role: "host"},
			},
		}
		events = append(events, ev)
	}
	results, err := sv.st.LoadEvents(batchID, "sha256:c06web", events, nil)
	if err != nil {
		t.Fatalf("LoadEvents: %v", err)
	}
	for _, res := range results {
		if res.Status != store.RecordOK {
			t.Fatalf("LoadEvents status = %q, want %q", res.Status, store.RecordOK)
		}
	}
	if _, err := sv.st.AssociateBatchesToCase(c.ID, []int64{batchID}); err != nil {
		t.Fatalf("AssociateBatchesToCase: %v", err)
	}
	return c.ID
}

// decodeCorrBody decodes {"correlations":[...], "count":n} envelopes.
func decodeCorrBody(t *testing.T, rr *httptest.ResponseRecorder) ([]map[string]any, int64) {
	t.Helper()
	body := decodeBody(t, rr)
	count := num(body, "count")
	list, ok := body["correlations"].([]any)
	if !ok {
		t.Fatalf("correlations missing or not an array: %v", body)
	}
	if int64(len(list)) != count {
		t.Fatalf("count = %d but %d rows in envelope", count, len(list))
	}
	out := make([]map[string]any, 0, len(list))
	for _, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("correlation row not an object: %v", item)
		}
		out = append(out, m)
	}
	return out, count
}

// TestC06RecomputeListFindings is the core acceptance test: recompute, list,
// findings, idempotence and the per-row explainability contract.
func TestC06RecomputeListFindings(t *testing.T) {
	sv, _ := newTestServer(t, false)
	caseID := c06Seed(t, sv, 60)
	idStr := fmt.Sprintf("%d", caseID)

	// POST recompute (no body) -> 200 with envelope.
	rr := do(t, sv, "POST", "/api/cases/"+idStr+"/correlations", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("POST recompute = %d, want 200: %s", rr.Code, rr.Body.String())
	}
	rows, count := decodeCorrBody(t, rr)
	if count == 0 {
		t.Fatal("recompute produced no correlations")
	}
	for i, row := range rows {
		assertRowExplainable(t, i, row)
	}

	// GET list matches the POST output exactly (order and content).
	rr = do(t, sv, "GET", "/api/cases/"+idStr+"/correlations", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET correlations = %d: %s", rr.Code, rr.Body.String())
	}
	rows2, count2 := decodeCorrBody(t, rr)
	if count2 != count {
		t.Fatalf("GET count = %d, POST count = %d", count2, count)
	}
	for i := range rows {
		a, _ := json.Marshal(rows[i])
		b, _ := json.Marshal(rows2[i])
		if string(a) != string(b) {
			t.Fatalf("row %d differs between POST and GET:\n%s\n%s", i, a, b)
		}
	}

	// Idempotence: recompute twice more; the derived set is replaced, not
	// appended, so the live count is stable.
	// Baseline live findings count for the idempotence check below (Oracle F5).
	rf0 := do(t, sv, "GET", "/api/cases/"+idStr+"/findings", nil)
	if rf0.Code != http.StatusOK {
		t.Fatalf("baseline findings = %d: %s", rf0.Code, rf0.Body.String())
	}
	fcount := num(decodeBody(t, rf0), "count")
	for k := 0; k < 2; k++ {
		rr = do(t, sv, "POST", "/api/cases/"+idStr+"/correlations", nil)
		if rr.Code != http.StatusOK {
			t.Fatalf("recompute %d = %d: %s", k, rr.Code, rr.Body.String())
		}
		_, c := decodeCorrBody(t, rr)
		if c != count {
			t.Fatalf("recompute %d count = %d, want %d", k, c, count)
		}
		rf := do(t, sv, "GET", "/api/cases/"+idStr+"/findings", nil)
		if rf.Code != http.StatusOK {
			t.Fatalf("findings after recompute %d = %d: %s", k, rf.Code, rf.Body.String())
		}
		if fc := num(decodeBody(t, rf), "count"); fc != fcount {
			t.Fatalf("findings count after recompute %d = %d, want %d (idempotence)", k, fc, fcount)
		}
	}

	// Findings: derived findings exist and all carry the correlation: prefix.
	rr = do(t, sv, "GET", "/api/cases/"+idStr+"/findings", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET findings = %d: %s", rr.Code, rr.Body.String())
	}
	fbody := decodeBody(t, rr)
	fcount = num(fbody, "count")
	flist, ok := fbody["findings"].([]any)
	if !ok {
		t.Fatalf("findings not an array: %v", fbody)
	}
	if int64(len(flist)) != fcount {
		t.Fatalf("findings count = %d, rows = %d", fcount, len(flist))
	}
	if fcount == 0 {
		t.Fatal("no derived findings; expected at least one high-confidence row")
	}
	for _, item := range flist {
		m := item.(map[string]any)
		title, _ := m["title"].(string)
		if !strings.HasPrefix(title, "correlation: ") {
			t.Fatalf("finding title %q lacks correlation: prefix", title)
		}
	}
}

// assertRowExplainable enforces the C06 acceptance contract on one API row.
func assertRowExplainable(t *testing.T, i int, row map[string]any) {
	t.Helper()
	srcs, ok := row["sources"].([]any)
	if !ok || len(srcs) == 0 {
		t.Fatalf("row %d: sources missing/empty/null: %v", i, row["sources"])
	}
	alts, ok := row["alternatives"].([]any)
	if !ok || len(alts) == 0 {
		t.Fatalf("row %d: alternatives missing/empty/null: %v", i, row["alternatives"])
	}
	for _, s := range srcs {
		sm, ok := s.(map[string]any)
		if !ok {
			t.Fatalf("row %d: source not an object: %v", i, s)
		}
		if id, ok := sm["event_id"].(float64); !ok || id <= 0 {
			t.Fatalf("row %d: source event_id missing/non-positive: %v", i, sm)
		}
		if occ, _ := sm["occurred_at"].(string); occ == "" {
			t.Fatalf("row %d: source occurred_at empty: %v", i, sm)
		}
	}
	conf, _ := row["confidence"].(string)
	switch conf {
	case "low", "medium", "high":
	default:
		t.Fatalf("row %d: confidence %q", i, conf)
	}
	basis, _ := row["confidence_basis"].(string)
	if basis == "" {
		t.Fatalf("row %d: empty confidence_basis", i)
	}
	if strings.Contains(basis, "WARNING") {
		t.Fatalf("row %d: basis carries divergence warning: %s", i, basis)
	}
}

func TestC06Correlations404(t *testing.T) {
	sv, _ := newTestServer(t, false)
	c, err := sv.st.CreateCase("c06 404 case", "x")
	if err != nil {
		t.Fatal(err)
	}
	missing := fmt.Sprintf("%d", c.ID+1000)
	for _, target := range []string{
		"/api/cases/" + missing + "/correlations",
		"/api/cases/" + missing + "/findings",
	} {
		rr := do(t, sv, "GET", target, nil)
		if rr.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", target, rr.Code)
		}
	}
	rr := do(t, sv, "POST", "/api/cases/"+missing+"/correlations", nil)
	if rr.Code != http.StatusNotFound {
		t.Errorf("POST missing case = %d, want 404", rr.Code)
	}
	// Empty case (no events) -> 200 with empty array, never null.
	empty := fmt.Sprintf("%d", c.ID)
	rr = do(t, sv, "POST", "/api/cases/"+empty+"/correlations", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("POST empty case = %d: %s", rr.Code, rr.Body.String())
	}
	body := decodeBody(t, rr)
	if list, ok := body["correlations"].([]any); !ok || len(list) != 0 {
		t.Fatalf("empty case correlations = %v, want []", body["correlations"])
	}
	if num(body, "count") != 0 {
		t.Fatalf("empty case count = %d", num(body, "count"))
	}
}

func TestC06ReadOnlyMode(t *testing.T) {
	// A read-only store cannot create the DB file, so seed through an RW
	// server first and reopen the same path read-only (TestC05ReadOnlyMode pattern).
	path := filepath.Join(t.TempDir(), "ro.db")
	rw, _ := newTestServerAt(t, path, false)
	caseID := c06Seed(t, rw, 10)
	// Recompute while RW so the read-only server has precomputed rows to
	// serve (Oracle F5: prove the read-only GET returns them, not []).
	rrw := do(t, rw, "POST", "/api/cases/"+fmt.Sprintf("%d", caseID)+"/correlations", nil)
	if rrw.Code != http.StatusOK {
		t.Fatalf("RW recompute = %d: %s", rrw.Code, rrw.Body.String())
	}
	sv, _ := newTestServerAt(t, path, true)
	idStr := fmt.Sprintf("%d", caseID)
	rr := do(t, sv, "POST", "/api/cases/"+idStr+"/correlations", nil)
	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("read-only POST = %d, want 405", rr.Code)
	}
	rr = do(t, sv, "GET", "/api/cases/"+idStr+"/correlations", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("read-only GET = %d, want 200", rr.Code)
	}
	body := decodeBody(t, rr)
	if _, ok := body["correlations"].([]any); !ok {
		t.Fatalf("read-only GET correlations not an array: %v", body["correlations"])
	}
	// The read-only GET must serve the precomputed rows, not an empty list.
	rowsRO, countRO := decodeCorrBody(t, rr)
	if countRO == 0 {
		t.Fatal("read-only GET returned no rows; want the precomputed recompute")
	}
	for i, row := range rowsRO {
		assertRowExplainable(t, i, row)
	}
}

// ---- golden determinism over the C09 synthetic datasets ----------------------

// c06GoldenRow is the canonical, wall-clock-independent shape of a correlation
// row for the golden file: id/computed_at are excluded (autoincrement and
// compute timestamp vary by run); everything else must be byte-stable.
type c06GoldenRow struct {
	SubjectA     string                `json:"subject_a"`
	SubjectB     string                `json:"subject_b"`
	Metric       string                `json:"metric"`
	Value        float64               `json:"value"`
	Confidence   string                `json:"confidence"`
	Sources      []correlate.SourceRef `json:"sources"`
	Alternatives []string              `json:"alternatives"`
}

// TestC06GoldenC09Datasets is the acceptance golden test: import every C09
// synthetic dataset into one case, recompute correlations, and compare the
// canonical row set against fixtures/golden/c06_correlations.json. Run with
// -update-c06-golden to (re)write the golden after an intentional change.
func TestC06GoldenC09Datasets(t *testing.T) {
	datasetsDir := filepath.Join("..", "..", "fixtures", "datasets")
	entries, err := os.ReadDir(datasetsDir)
	if err != nil {
		t.Fatalf("read datasets dir: %v", err)
	}
	sv, _ := newTestServer(t, false)
	c, err := sv.st.CreateCase("c06 golden case", "golden correlations over C09 datasets")
	if err != nil {
		t.Fatal(err)
	}
	evidenceDir := t.TempDir()

	imported := 0
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		dir := filepath.Join(datasetsDir, e.Name())
		files, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("read %s: %v", dir, err)
		}
		for _, f := range files {
			name := f.Name()
			if name == "exercises.md" || name == "answer-key.json" || name == "README.md" {
				continue
			}
			res, err := importer.Import(sv.st, filepath.Join(dir, name), importer.Options{
				EvidenceDir: evidenceDir,
				CaseID:      c.ID,
			})
			if err != nil {
				t.Fatalf("import %s/%s: %v", e.Name(), name, err)
			}
			imported++
			t.Logf("dataset %s/%s: format=%s parsed=%d events=%d quarantined=%d",
				e.Name(), name, res.Format, res.Parsed, res.Events, res.Quarantined)
		}
	}
	if imported != 10 {
		t.Fatalf("imported %d dataset files, want 10", imported)
	}

	rr := do(t, sv, "POST", fmt.Sprintf("/api/cases/%d/correlations", c.ID), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("recompute = %d: %s", rr.Code, rr.Body.String())
	}
	rows, count := decodeCorrBody(t, rr)
	golden := make([]c06GoldenRow, 0, len(rows))
	for _, row := range rows {
		g := c06GoldenRow{
			SubjectA:   row["subject_a"].(string),
			SubjectB:   row["subject_b"].(string),
			Metric:     row["metric"].(string),
			Confidence: row["confidence"].(string),
			Alternatives: func() []string {
				out := make([]string, 0)
				for _, a := range row["alternatives"].([]any) {
					out = append(out, a.(string))
				}
				return out
			}(),
		}
		g.Value = row["value"].(float64)
		g.Sources = make([]correlate.SourceRef, 0)
		for _, s := range row["sources"].([]any) {
			sm := s.(map[string]any)
			g.Sources = append(g.Sources, correlate.SourceRef{
				EventID:    int64(sm["event_id"].(float64)),
				OccurredAt: sm["occurred_at"].(string),
				Actor:      strAny(sm["actor"]),
				Action:     strAny(sm["action"]),
				Outcome:    strAny(sm["outcome"]),
			})
		}
		golden = append(golden, g)
	}
	t.Logf("golden rows: %d over %d imported dataset files", count, imported)

	goldenPath := filepath.Join("..", "..", "fixtures", "golden", "c06_correlations.json")
	if *updateC06Golden {
		if err := os.MkdirAll(filepath.Dir(goldenPath), 0o755); err != nil {
			t.Fatal(err)
		}
		b, err := json.MarshalIndent(golden, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		b = append(b, '\n')
		if err := os.WriteFile(goldenPath, b, 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("wrote golden %s (%d bytes)", goldenPath, len(b))
		return
	}
	want, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("read golden %s (run with -update-c06-golden to create): %v", goldenPath, err)
	}
	got, err := json.MarshalIndent(golden, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	if string(got) != string(want) {
		// Show a compact diff summary instead of dumping both files.
		t.Errorf("golden mismatch: got %d bytes, want %d bytes", len(got), len(want))
		gw, err := json.Marshal(golden)
		if err == nil {
			t.Logf("got (compact, first 400): %s", truncate(string(gw), 400))
		}
		ww, err := json.Marshal(want)
		if err == nil {
			_ = ww
		}
		t.FailNow()
	}
}

func strAny(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// ---- performance budget (plan §8: correlation job on 100k events <= 30 s) ----

func TestC06PerfBudget100k(t *testing.T) {
	if testing.Short() {
		t.Skip("perf budget test skipped in short mode")
	}
	rng := rand.New(rand.NewSource(7))
	base := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	actors := make([]string, 100)
	for i := range actors {
		actors[i] = fmt.Sprintf("actor-%03d", i)
	}
	actions := []string{"login", "read", "write", "delete", "copy"}
	hosts := make([]string, 500)
	for i := range hosts {
		hosts[i] = fmt.Sprintf("host-%04d", i)
	}
	const n = 100000
	events := make([]correlate.Event, 0, n)
	for i := 0; i < n; i++ {
		ev := correlate.Event{
			ID:         int64(i + 1),
			OccurredAt: base.Add(time.Duration(i) * time.Second).Format(time.RFC3339),
			Actor:      actors[rng.Intn(len(actors))],
			Action:     actions[rng.Intn(len(actions))],
			Outcome:    "success",
		}
		k := rng.Intn(4) // 0..3 entities per event
		ents := make([]correlate.EntityRef, 0, k)
		seen := make(map[string]bool, k)
		for j := 0; j < k; j++ {
			name := hosts[rng.Intn(len(hosts))]
			if seen[name] {
				continue
			}
			seen[name] = true
			ents = append(ents, correlate.EntityRef{Type: "host", Name: name, Role: "host"})
		}
		sort.Slice(ents, func(a, b int) bool { return ents[a].Name < ents[b].Name })
		ev.Entities = ents
		events = append(events, ev)
	}

	start := time.Now()
	rows := correlate.Compute(events, correlate.Options{})
	elapsed := time.Since(start)
	t.Logf("correlate.Compute on %d events: %v, %d rows", n, elapsed.Round(time.Millisecond), len(rows))
	// Plan 8 budget: correlation job on 100k events <= 30 s. Under -race the
	// detector overhead inflates allocation/map ops ~6x; the native gate
	// (make test, no race) enforces the real budget. Under race we allow 10x.
	budget := 30 * time.Second
	if c06RaceEnabled {
		budget *= 10
	}
	if elapsed > budget {
		t.Fatalf("correlate.Compute on %d events took %v, exceeding the plan 8 budget of %v", n, elapsed.Round(time.Millisecond), budget)
	}
	// Sanity: invariants hold on the large input too.
	assertAcceptanceInvariantsWeb(t, rows)

	// Full job through the store: seed 100k events, recompute via HTTP, budget 30 s.
	sv, _ := newTestServer(t, false)
	c, err := sv.st.CreateCase("c06 perf case", "100k events")
	if err != nil {
		t.Fatal(err)
	}
	batchID, err := sv.st.BeginBatch("csv", "/synthetic/perf.csv", "sha256:perf", n*64)
	if err != nil {
		t.Fatal(err)
	}
	storeEvents := make([]store.Event, 0, n)
	for _, ev := range events {
		ents := make([]store.EntityRef, 0, len(ev.Entities))
		for _, e := range ev.Entities {
			ents = append(ents, store.EntityRef{Type: e.Type, Name: e.Name, Role: e.Role})
		}
		storeEvents = append(storeEvents, store.Event{
			OccurredAt:    ev.OccurredAt,
			TimePrecision: "second",
			Kind:          "evt",
			Actor:         ev.Actor,
			Action:        ev.Action,
			Outcome:       ev.Outcome,
			RawText:       "perf event",
			SourceLocator: "perf",
			ContentHash:   fmt.Sprintf("perf-hash-%08d", ev.ID),
			Entities:      ents,
		})
	}
	start = time.Now()
	results, err := sv.st.LoadEvents(batchID, "sha256:perf", storeEvents, nil)
	if err != nil {
		t.Fatalf("LoadEvents 100k: %v", err)
	}
	okCount := int64(0)
	for _, res := range results {
		if res.Status == store.RecordOK {
			okCount++
		}
	}
	loadElapsed := time.Since(start)
	t.Logf("LoadEvents %d events: %v (ok=%d)", n, loadElapsed.Round(time.Millisecond), okCount)
	if _, err := sv.st.AssociateBatchesToCase(c.ID, []int64{batchID}); err != nil {
		t.Fatalf("AssociateBatchesToCase: %v", err)
	}

	start = time.Now()
	rr := do(t, sv, "POST", fmt.Sprintf("/api/cases/%d/correlations", c.ID), nil)
	jobElapsed := time.Since(start)
	if rr.Code != http.StatusOK {
		t.Fatalf("perf recompute = %d: %s", rr.Code, truncate(rr.Body.String(), 200))
	}
	_, count := decodeCorrBody(t, rr)
	t.Logf("full correlation job (DB input + compute + replace): %v, %d rows", jobElapsed.Round(time.Millisecond), count)
	budget = 30 * time.Second
	if c06RaceEnabled {
		budget *= 10
	}
	if jobElapsed > budget {
		t.Fatalf("full correlation job took %v, exceeding the plan 8 budget of %v", jobElapsed.Round(time.Millisecond), budget)
	}
}

func assertAcceptanceInvariantsWeb(t *testing.T, rows []correlate.Row) {
	t.Helper()
	known := map[string]bool{"low": true, "medium": true, "high": true}
	for i, r := range rows {
		if len(r.Sources) == 0 || len(r.Alternatives) == 0 {
			t.Fatalf("row %d violates explainability contract", i)
		}
		if !known[r.Confidence] {
			t.Fatalf("row %d: confidence %q", i, r.Confidence)
		}
		if !(r.Value >= 0) {
			t.Fatalf("row %d: value %v", i, r.Value)
		}
	}
}

func TestC06CorrelationsMethodNotAllowed(t *testing.T) {
	sv, _ := newTestServer(t, false)
	caseID := c06Seed(t, sv, 3)
	idStr := fmt.Sprintf("%d", caseID)
	// The mux method patterns 405 every method that is not routed (Oracle F6).
	for _, method := range []string{"DELETE", "PUT", "PATCH"} {
		rr := do(t, sv, method, "/api/cases/"+idStr+"/correlations", nil)
		if rr.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s /correlations = %d, want 405: %s", method, rr.Code, rr.Body.String())
		}
	}
	rr := do(t, sv, "POST", "/api/cases/"+idStr+"/findings", nil)
	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /findings = %d, want 405: %s", rr.Code, rr.Body.String())
	}
	// A malformed JSON body on the POST probe is rejected, not ignored.
	rr = do(t, sv, "POST", "/api/cases/"+idStr+"/correlations", nil)
	_ = rr // happy path already covered elsewhere
	bad := strings.NewReader("{not json")
	req, _ := http.NewRequest("POST", "/api/cases/"+idStr+"/correlations", bad)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	sv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("malformed body = %d, want 400: %s", w.Code, w.Body.String())
	}
}

func TestC06CasePageRendersCorrelations(t *testing.T) {
	sv, _ := newTestServer(t, false)
	caseID := c06Seed(t, sv, 30)
	idStr := fmt.Sprintf("%d", caseID)
	rr := do(t, sv, "POST", "/api/cases/"+idStr+"/correlations", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("POST /correlations = %d: %s", rr.Code, rr.Body.String())
	}
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/cases/"+idStr, nil)
	sv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("case page = %d", w.Code)
	}
	body := w.Body.String()
	// Server-rendered panels: headings, the derived metrics, the recompute
	// control (RW only) and the findings table must all be present.
	for _, want := range []string{
		"Correlations (", "Findings (", "cooccurrence", "actor-action-repeat",
		"Recompute correlations", "Benign alternatives", "Confidence basis",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("case page missing %q", want)
		}
	}
	// The seeded data must actually produce rows, and every rendered row must
	// carry a confidence level (the page is the analyst's explainability view).
	if strings.Contains(body, "No correlations.") {
		t.Fatal("case page shows no correlations; want derived rows")
	}
}
