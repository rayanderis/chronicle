// C08: redacted-safe report exports (plan §10). Four formats (JSON, CSV,
// HTML, PDF) served from a single GET /api/export endpoint. Redaction is
// applied at export/render time only — stored originals and DB rows are
// never modified (preservation wins, plan D-5). Every export appends one
// row to the append-only audit_log; read-only mode rejects the audit write
// (ErrReadOnly) which is treated as expected, not an error.
package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"chronicle/internal/redact"
	"chronicle/internal/report"
	"chronicle/internal/store"
)

// redactStrictKey is the settings key for fictional-PII allow-list
// inversion (plan §7): when "on", entity names outside the known allow-list
// are masked to [REDACTED:entity] at export time.
const redactStrictKey = "redact_strict"

// normalizeRedactStrict validates a submitted strict-redaction setting.
// Accepted values: "on" and "off" (case-insensitive, trimmed).
func normalizeRedactStrict(v string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "on":
		return "on", true
	case "off":
		return "off", true
	}
	return "", false
}

// redactStrictEnabled reports whether settings.redact_strict is on.
// Missing or invalid values fall back to off (defensive default).
func (sv *Server) redactStrictEnabled() bool {
	v, ok, err := sv.st.GetSetting(redactStrictKey)
	if err != nil || !ok {
		return false
	}
	s, valid := normalizeRedactStrict(v)
	return valid && s == "on"
}

// redactAllowlistKey names the comma-separated allow-list of fictional
// entity names that strict mode (R3) lets through. Empty/missing means
// strict mode masks every entity name (fail-closed inversion).
const redactAllowlistKey = "redact_allowlist"

// redactAllowlist reads settings.redact_allowlist into a name set.
func (sv *Server) redactAllowlist() map[string]bool {
	out := map[string]bool{}
	v, ok, err := sv.st.GetSetting(redactAllowlistKey)
	if err != nil || !ok {
		return out
	}
	for _, part := range strings.Split(v, ",") {
		if name := strings.TrimSpace(part); name != "" {
			out[name] = true
		}
	}
	return out
}

// buildReport assembles the C08 view model from the store. It performs no
// redaction itself — handleExport applies redaction so the same builder can
// serve both strict and non-strict modes without duplicating queries.
func (sv *Server) buildReport(caseID int64, strict bool) (report.Report, error) {
	rep := report.Report{
		Title:       "Chronicle case export - synthetic",
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
	}
	var casePtr *int64
	if caseID > 0 {
		c, err := sv.st.GetCase(caseID, false)
		if err != nil {
			return rep, err // store.ErrNotFound propagates to the handler
		}
		rep.Title = "Chronicle case export - " + c.Title
		rep.Case = &report.CaseBlock{
			ID: c.ID, Title: c.Title, Status: c.Status,
			Summary: c.Summary, OpenedAt: c.OpenedAt,
		}
		casePtr = &c.ID
	}
	events, err := sv.st.ListEvents(store.EventFilter{CaseID: casePtr, Limit: 1000})
	if err != nil {
		return rep, err
	}
	for _, ev := range events {
		rep.Events = append(rep.Events, report.EventBlock{
			ID: ev.ID, CaseID: ev.CaseID, OccurredAt: ev.OccurredAt,
			TimeStart: ev.TimeStart, TimeEnd: ev.TimeEnd, Precision: ev.Precision,
			Kind: ev.Kind, Actor: ev.Actor, Action: ev.Action, Outcome: ev.Outcome,
			RawText: ev.RawText, Locator: ev.Locator, BatchID: ev.BatchID,
			ContentHash: ev.ContentHash,
		})
	}
	const maxReportEntities = 10000
	var entities []store.Entity
	if casePtr != nil {
		entities, err = sv.st.ListEntitiesForCase(*casePtr, maxReportEntities+1)
	} else {
		entities, err = sv.st.ListEntities(nil, maxReportEntities+1)
	}
	if err != nil {
		return rep, err
	}
	// Never export with a partial entity dictionary in strict mode.
	if len(entities) > maxReportEntities {
		if strict {
			return rep, errors.New("strict export exceeds entity limit")
		}
		entities = entities[:maxReportEntities]
	}
	for _, e := range entities {
		rep.Entities = append(rep.Entities, report.EntityBlock{
			ID: e.ID, CaseID: e.CaseID, Type: e.Type, Name: e.Name,
			FirstSeen: e.FirstSeen, LastSeen: e.LastSeen, ContentHash: e.ContentHash,
		})
	}
	var findings []store.FindingRow
	if caseID > 0 {
		findings, err = sv.st.ListFindings(caseID)
	} else {
		findings, err = sv.st.ListAllFindings(1000)
	}
	if err != nil {
		return rep, err
	}
	for _, f := range findings {
		rep.Findings = append(rep.Findings, report.FindingBlock{
			ID: f.ID, CaseID: f.CaseID, Title: f.Title, Detail: f.Detail,
			Confidence: f.Confidence, CreatedAt: f.CreatedAt,
		})
	}
	batches, err := sv.st.ListBatches()
	if err != nil {
		return rep, err
	}
	for _, b := range batches {
		if casePtr != nil && (b.CaseID == nil || *b.CaseID != *casePtr) {
			continue // case-scoped exports carry only that case's batches
		}
		recs, evs := parseBatchStats(b.StatsJSON)
		rep.Evidence.Batches = append(rep.Evidence.Batches, report.BatchBlock{
			ID: b.ID, Format: b.Format, SourceSHA256: b.SourceSHA256,
			Status: b.Status, Bytes: b.Bytes, RecordCount: recs, EventCount: evs,
		})
	}
	rep.Limitations = []string{
		"redaction applies at export time only; stored originals and DB rows are never modified",
		"PDF text layout uses character-cell wrapping, not real glyph metrics",
		"CSV export is one RFC 4180 table; section tags live in column 1",
		"entity-name masking requires settings redact_strict=on",
	}
	// Stable JSON array contract: empty sections serialize as [] not null.
	if rep.Events == nil {
		rep.Events = []report.EventBlock{}
	}
	if rep.Entities == nil {
		rep.Entities = []report.EntityBlock{}
	}
	if rep.Findings == nil {
		rep.Findings = []report.FindingBlock{}
	}
	if rep.Evidence.Batches == nil {
		rep.Evidence.Batches = []report.BatchBlock{}
	}
	return rep, nil
}

// parseBatchStats extracts record/event counts from an import batch's
// stats_json column. Unparseable or empty stats yield zeros (the evidence
// appendix degrades gracefully rather than failing the export).
func parseBatchStats(statsJSON string) (records, events int64) {
	if strings.TrimSpace(statsJSON) == "" {
		return 0, 0
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(statsJSON), &m); err != nil {
		return 0, 0
	}
	for _, key := range []string{"parsed", "records", "record_count"} {
		if v, ok := m[key].(float64); ok {
			records = int64(v)
			break
		}
	}
	for _, key := range []string{"loaded", "events", "event_count"} {
		if v, ok := m[key].(float64); ok {
			events = int64(v)
			break
		}
	}
	return records, events
}

// exportFormats maps the accepted ?format= values to file extensions.
var exportFormats = map[string]string{
	"json": "json",
	"csv":  "csv",
	"html": "html",
	"pdf":  "pdf",
}

// handleExport serves GET /api/export?format=json|csv|html|pdf&case=<id>.
// case omitted exports everything; case must be a positive integer
// (0, negative or unparseable -> 400). Redaction is applied here, at
// export time, never on stored data. Every successful export appends one
// audit row; in read-only mode the audit write fails with ErrReadOnly,
// which is expected and ignored.
func (sv *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "json"
	}
	if _, ok := exportFormats[format]; !ok {
		writeError(w, http.StatusBadRequest, "format must be one of: csv, html, json, pdf")
		return
	}
	caseID := int64(0)
	if q := strings.TrimSpace(r.URL.Query().Get("case")); q != "" {
		n, err := strconv.ParseInt(q, 10, 64)
		if err != nil || n <= 0 {
			writeError(w, http.StatusBadRequest, "case must be a positive integer")
			return
		}
		caseID = n
	}
	strict := sv.redactStrictEnabled()
	rep, err := sv.buildReport(caseID, strict)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "case not found")
			return
		}
		storeError(w, err)
		return
	}

	// Export-time redaction (plan §7/§10): credential keywords and
	// high-entropy tokens always; fictional-PII allow-list inversion only
	// when settings.redact_strict=on. Provenance hashes pass through
	// un-redacted so evidence stays verifiable.
	names := make([]string, 0, len(rep.Entities))
	for _, e := range rep.Entities {
		names = append(names, e.Name)
	}
	report.ApplyRedactions(&rep, redact.Options{
		Strict:      strict,
		EntityNames: names,
		Allowlist:   sv.redactAllowlist(),
	})

	var buf bytes.Buffer
	ctype := "application/octet-stream"
	switch format {
	case "json":
		ctype = "application/json; charset=utf-8"
		err = report.WriteJSON(&buf, rep)
	case "csv":
		ctype = "text/csv; charset=utf-8"
		err = report.WriteCSV(&buf, rep)
	case "html":
		ctype = "text/html; charset=utf-8"
		err = report.WriteHTML(&buf, rep)
	case "pdf":
		ctype = "application/pdf"
		err = report.WritePDF(&buf, rep)
	}
	if err != nil {
		storeError(w, err)
		return
	}
	w.Header().Set("Content-Type", ctype)
	if format == "html" {
		w.Header().Set("Content-Disposition", `inline; filename="chronicle-report.html"`)
	} else {
		w.Header().Set("Content-Disposition", `attachment; filename="chronicle-export.`+exportFormats[format]+`"`)
	}

	// Redaction/export audit trail (plan §10). Read-only mode rejects the
	// write; that is expected, not an error.
	detail := map[string]any{
		"format": format, "case_id": caseID, "strict": strict,
		"total_redactions": rep.Redactions.Total, "events": len(rep.Events),
	}
	if aerr := sv.st.AppendAudit("export.report", "export:"+format, detail); aerr != nil &&
		!errors.Is(aerr, store.ErrReadOnly) {
		log.Printf("c08: audit append failed: %v", aerr)
	}
	w.Write(buf.Bytes())
}
