package store

// C06 store-layer contract tests (Oracle review F2): the write path is
// fail-closed — unknown metrics, confidence values that diverge from the
// pure rule, and blank benign alternatives are rejected before any write —
// and the read path re-validates every row so corrupted data surfaces as an
// error instead of silently passing through the API.

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"chronicle/internal/correlate"
	"chronicle/internal/sqlite"
)

func c06OpenStore(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "c06.db")
	st, err := Open(Options{Path: path, Actor: "c06-test"})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st, path
}

// c06ValidRow builds a row that satisfies every validateCorrelationRow
// check, with confidence derived from the pure rule (so the divergence
// cross-check passes unless a test deliberately breaks it).
func c06ValidRow(t *testing.T, metric string, value float64) correlate.Row {
	t.Helper()
	conf, _ := correlate.ConfidenceFor(metric, value)
	return correlate.Row{
		SubjectA:   "alpha",
		SubjectB:   "beta",
		Metric:     metric,
		Value:      value,
		Confidence: conf,
		Sources: []correlate.SourceRef{{
			EventID:    1,
			OccurredAt: "2026-03-01T00:00:00Z",
			Actor:      "alice",
			Action:     "login",
			Outcome:    "success",
		}},
		Alternatives: []string{"routine scheduled activity"},
	}
}

func TestStoreCorrelateRejectsUnknownMetric(t *testing.T) {
	st, _ := c06OpenStore(t)
	c, err := st.CreateCase("c06", "synthetic")
	if err != nil {
		t.Fatalf("create case: %v", err)
	}
	row := c06ValidRow(t, "metric-that-does-not-exist", 5)
	err = st.ReplaceCorrelations(c.ID, []correlate.Row{row})
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown metric: err = %v, want ErrInvalid", err)
	}
	if !strings.Contains(err.Error(), "metric") {
		t.Errorf("error should name the offending field, got %v", err)
	}
	// Nothing was written: a valid recompute afterwards still works.
	good := c06ValidRow(t, correlate.MetricActorActionRepeat, 5)
	if err := st.ReplaceCorrelations(c.ID, []correlate.Row{good}); err != nil {
		t.Fatalf("valid recompute after rejection: %v", err)
	}
	rows, err := st.ListCorrelations(c.ID)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows = %d, want 1", len(rows))
	}
}

func TestStoreCorrelateRejectsConfidenceDivergence(t *testing.T) {
	st, _ := c06OpenStore(t)
	c, err := st.CreateCase("c06", "synthetic")
	if err != nil {
		t.Fatalf("create case: %v", err)
	}
	row := c06ValidRow(t, correlate.MetricCooccurrence, 1)
	// Pure rule says value 1 is low; claim high instead.
	row.Confidence = correlate.ConfidenceHigh
	err = st.ReplaceCorrelations(c.ID, []correlate.Row{row})
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("divergent confidence: err = %v, want ErrInvalid", err)
	}
	if !strings.Contains(err.Error(), "pure rule") {
		t.Errorf("error should cite the pure rule, got %v", err)
	}
}

func TestStoreCorrelateRejectsBlankAlternative(t *testing.T) {
	st, _ := c06OpenStore(t)
	c, err := st.CreateCase("c06", "synthetic")
	if err != nil {
		t.Fatalf("create case: %v", err)
	}
	row := c06ValidRow(t, correlate.MetricTemporalProximity, 3)
	row.Alternatives = []string{"   ", "valid alternative"}
	err = st.ReplaceCorrelations(c.ID, []correlate.Row{row})
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("blank alternative: err = %v, want ErrInvalid", err)
	}
	if !strings.Contains(err.Error(), "blank") {
		t.Errorf("error should name the blank alternative, got %v", err)
	}
}

func TestStoreListCorrelationsFailClosedOnCorruption(t *testing.T) {
	st, path := c06OpenStore(t)
	c, err := st.CreateCase("c06", "synthetic")
	if err != nil {
		t.Fatalf("create case: %v", err)
	}
	row := c06ValidRow(t, correlate.MetricActorActionRepeat, 1) // low confidence
	if err := st.ReplaceCorrelations(c.ID, []correlate.Row{row}); err != nil {
		t.Fatalf("replace: %v", err)
	}
	// Sanity: the clean read path works.
	rows, err := st.ListCorrelations(c.ID)
	if err != nil {
		t.Fatalf("clean list: %v", err)
	}
	if len(rows) != 1 || rows[0].Confidence != correlate.ConfidenceLow {
		t.Fatalf("clean rows = %+v, want one low-confidence row", rows)
	}
	// Corrupt the stored row behind the store's back: flip confidence to a
	// value the pure rule cannot produce for this (metric, value).
	raw, err := sqlite.Open(path, sqlite.Opts{})
	if err != nil {
		t.Fatalf("raw open: %v", err)
	}
	if err := raw.Exec(`UPDATE correlations SET confidence = 'high' WHERE case_id = ?`, c.ID); err != nil {
		_ = raw.Close()
		t.Fatalf("corrupt: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("raw close: %v", err)
	}
	// The read path must now fail closed instead of serving the bad row.
	if _, err := st.ListCorrelations(c.ID); err == nil {
		t.Fatalf("corrupted row served without error; want fail-closed re-validation")
	} else if !strings.Contains(err.Error(), "failed re-validation") {
		t.Errorf("error should report re-validation failure, got %v", err)
	}
}

func TestStoreCorrelateRejectsDuplicateRows(t *testing.T) {
	st, _ := c06OpenStore(t)
	c, err := st.CreateCase("c06", "synthetic")
	if err != nil {
		t.Fatalf("create case: %v", err)
	}
	row := c06ValidRow(t, correlate.MetricActorActionRepeat, 5)
	// Two identical (metric, subject_a, subject_b) rows: the engine cannot
	// produce them (one row per key by construction), so a direct caller
	// supplying them is buggy. Reject fail-closed (Oracle F2).
	err = st.ReplaceCorrelations(c.ID, []correlate.Row{row, row})
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("duplicate rows: err = %v, want ErrInvalid", err)
	}
	if !strings.Contains(err.Error(), "duplicate") {
		t.Errorf("error should name the defect, got %v", err)
	}
	// Nothing was written by the rejected call.
	rows, err := st.ListCorrelations(c.ID)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("rows = %d, want 0 after rejection", len(rows))
	}
}
