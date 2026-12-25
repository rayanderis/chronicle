package web

// C06 explainable-correlation endpoints (plan §8 C06):
//   POST /api/cases/{id}/correlations  recompute derived correlations
//   GET  /api/cases/{id}/correlations  list live correlations
//   GET  /api/cases/{id}/findings      list live derived+analyst findings
//
// Every correlation row carries >= 1 evidence source pointer and >= 1 benign
// alternative (C06 acceptance). confidence_basis is DERIVED at response time
// from the pure rule correlate.ConfidenceFor and is never persisted.
// Read-only mode passes the GETs through and 405s the POST via the C02
// middleware (isMutating), same as C05.

import (
	"net/http"

	"chronicle/internal/correlate"
	"chronicle/internal/store"
)

// correlationView is the API envelope for one correlations-table row.
type correlationView struct {
	ID              int64                 `json:"id"`
	CaseID          int64                 `json:"case_id"`
	SubjectA        string                `json:"subject_a"`
	SubjectB        string                `json:"subject_b"`
	Metric          string                `json:"metric"`
	Value           float64               `json:"value"`
	Confidence      string                `json:"confidence"`
	ConfidenceBasis string                `json:"confidence_basis"`
	Sources         []correlate.SourceRef `json:"sources"`
	Alternatives    []string              `json:"alternatives"`
	ComputedAt      string                `json:"computed_at"`
}

// findingView is the API envelope for one findings-table row.
type findingView struct {
	ID         int64  `json:"id"`
	CaseID     int64  `json:"case_id"`
	Title      string `json:"title"`
	Detail     string `json:"detail"`
	Confidence string `json:"confidence"`
	CreatedAt  string `json:"created_at"`
}

func correlationViews(rows []store.CorrelationRow) []correlationView {
	out := make([]correlationView, 0, len(rows))
	for _, c := range rows {
		level, basis := correlate.ConfidenceFor(c.Metric, c.Value)
		// Defence in depth: the stored confidence must agree with the pure
		// rule; if it ever diverges the basis would be misleading.
		if level != c.Confidence {
			basis = basis + " (WARNING: stored confidence disagrees with rule)"
		}
		srcs := c.Sources
		if srcs == nil {
			srcs = make([]correlate.SourceRef, 0)
		}
		alts := c.Alternatives
		if alts == nil {
			alts = make([]string, 0)
		}
		out = append(out, correlationView{
			ID: c.ID, CaseID: c.CaseID,
			SubjectA: c.SubjectA, SubjectB: c.SubjectB,
			Metric: c.Metric, Value: c.Value, Confidence: c.Confidence,
			ConfidenceBasis: basis,
			Sources:         srcs, Alternatives: alts,
			ComputedAt: c.ComputedAt,
		})
	}
	return out
}

func findingViews(rows []store.FindingRow) []findingView {
	out := make([]findingView, 0, len(rows))
	for _, f := range rows {
		out = append(out, findingView{
			ID: f.ID, CaseID: f.CaseID, Title: f.Title,
			Detail: f.Detail, Confidence: f.Confidence, CreatedAt: f.CreatedAt,
		})
	}
	return out
}

// handleRecomputeCorrelations implements POST /api/cases/{id}/correlations:
// recompute the derived correlation set for the case (delete-and-replace of
// DERIVED data only; evidence rows and analyst findings are untouched). The
// request body is optional; when present it must be a single JSON value.
// Body probe contract (Oracle F6): a present body is validated as one JSON
// value and then IGNORED — recompute takes no parameters. Malformed JSON =>
// 400; methods other than POST (e.g. DELETE/PUT) => 405 from the mux method
// pattern; both are covered by TestC06CorrelationsMethodNotAllowed.
func (sv *Server) handleRecomputeCorrelations(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	if _, err := sv.st.GetCase(id, false); err != nil {
		storeError(w, err)
		return
	}
	if r.ContentLength > 0 {
		var probe map[string]any
		if !decodeJSON(w, r, &probe) {
			return
		}
	}
	events, err := sv.st.CorrelationInput(id)
	if err != nil {
		storeError(w, err)
		return
	}
	rows := correlate.Compute(events, correlate.Options{})
	if err := sv.st.ReplaceCorrelations(id, rows); err != nil {
		storeError(w, err)
		return
	}
	stored, err := sv.st.ListCorrelations(id)
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"correlations": correlationViews(stored),
		"count":        len(stored),
	})
}

// handleListCorrelations implements GET /api/cases/{id}/correlations.
func (sv *Server) handleListCorrelations(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	if _, err := sv.st.GetCase(id, false); err != nil {
		storeError(w, err)
		return
	}
	rows, err := sv.st.ListCorrelations(id)
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"correlations": correlationViews(rows),
		"count":        len(rows),
	})
}

// handleListFindings implements GET /api/cases/{id}/findings (live rows only;
// soft-deleted derived findings from previous compute runs stay hidden).
func (sv *Server) handleListFindings(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	if _, err := sv.st.GetCase(id, false); err != nil {
		storeError(w, err)
		return
	}
	rows, err := sv.st.ListFindings(id)
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"findings": findingViews(rows),
		"count":    len(rows),
	})
}
