// Package report renders the C08 export view model into the four formats
// required by plan §10: HTML, JSON, CSV and PDF.
//
// Redaction is applied to the model at export time (ApplyRedactions). Stored
// originals and DB rows are never mutated — preservation wins (plan D-5).
// Every writer is a pure function of the Report model, so identical models
// produce identical bytes (JSON, CSV, HTML, PDF).
package report

import (
	"sort"

	"chronicle/internal/redact"
)

// Report is the single view model shared by all four export formats.
type Report struct {
	Title       string         `json:"title"`
	GeneratedAt string         `json:"generated_at"`
	Case        *CaseBlock     `json:"case,omitempty"`
	Redactions  RedactionBlock `json:"redactions"`
	Events      []EventBlock   `json:"events"`
	Findings    []FindingBlock `json:"findings"`
	Entities    []EntityBlock  `json:"entities"`
	Evidence    EvidenceBlock  `json:"evidence"`
	Limitations []string       `json:"limitations"`
}

// CaseBlock describes the case the export was generated for (nil = all cases).
type CaseBlock struct {
	ID       int64  `json:"id"`
	Title    string `json:"title"`
	Status   string `json:"status"`
	Summary  string `json:"summary"`
	OpenedAt string `json:"opened_at"`
}

// RedactionBlock is the "Redactions applied" section (plan §10).
type RedactionBlock struct {
	Strict bool         `json:"strict"`
	Rules  []redact.Hit `json:"rules"`
	Total  int          `json:"total"`
	Note   string       `json:"note"`
}

// EventBlock is one timeline event, redacted at export time.
type EventBlock struct {
	ID          int64   `json:"id"`
	CaseID      *int64  `json:"case_id,omitempty"`
	OccurredAt  string  `json:"occurred_at"`
	TimeStart   *string `json:"time_start,omitempty"`
	TimeEnd     *string `json:"time_end,omitempty"`
	Precision   string  `json:"precision"`
	Kind        string  `json:"kind"`
	Actor       string  `json:"actor"`
	Action      string  `json:"action"`
	Outcome     string  `json:"outcome"`
	RawText     string  `json:"raw_text"`
	Locator     string  `json:"source_locator"`
	BatchID     int64   `json:"source_batch"`
	ContentHash string  `json:"content_hash"`
}

// FindingBlock is one explainable correlation finding.
type FindingBlock struct {
	ID         int64  `json:"id"`
	CaseID     int64  `json:"case_id"`
	Title      string `json:"title"`
	Detail     string `json:"detail"`
	Confidence string `json:"confidence"`
	CreatedAt  string `json:"created_at"`
}

// EntityBlock is one extracted entity.
type EntityBlock struct {
	ID          int64  `json:"id"`
	CaseID      *int64 `json:"case_id,omitempty"`
	Type        string `json:"type"`
	Name        string `json:"name"`
	FirstSeen   string `json:"first_seen"`
	LastSeen    string `json:"last_seen"`
	ContentHash string `json:"content_hash"`
}

// EvidenceBlock is the evidence appendix: one row per import batch with its
// source sha256 and record counts (plan §10). SourceSHA256 and ContentHash
// values are provenance identifiers and are deliberately NOT passed through
// the free-text redaction rules.
type EvidenceBlock struct {
	Batches []BatchBlock `json:"batches"`
}

// BatchBlock is one import batch provenance row.
type BatchBlock struct {
	ID           int64  `json:"batch_id"`
	Format       string `json:"format"`
	SourceSHA256 string `json:"source_sha256"`
	Status       string `json:"status"`
	Bytes        int64  `json:"bytes"`
	RecordCount  int64  `json:"record_count"`
	EventCount   int64  `json:"event_count"`
}

// ApplyRedactions applies the redact rules to every free-text field of the
// model and records per-rule hit counts on r.Redactions. Evidence hashes and
// content hashes are provenance identifiers and are left untouched.
func ApplyRedactions(r *Report, o redact.Options) {
	redactField := redact.NewRedactor(o)
	var all []redact.Hit
	red := func(s string) string {
		out, hits := redactField(s)
		all = append(all, hits...)
		return out
	}
	r.Title = red(r.Title)
	for i := range r.Events {
		e := &r.Events[i]
		e.RawText = red(e.RawText)
		e.Actor = red(e.Actor)
		e.Action = red(e.Action)
		e.Outcome = red(e.Outcome)
	}
	for i := range r.Findings {
		f := &r.Findings[i]
		f.Title = red(f.Title)
		f.Detail = red(f.Detail)
	}
	for i := range r.Entities {
		e := &r.Entities[i]
		e.Name = red(e.Name)
	}
	if r.Case != nil {
		r.Case.Title = red(r.Case.Title)
		r.Case.Summary = red(r.Case.Summary)
	}

	summary := redact.Summary(all)
	rules := make([]redact.Hit, 0, len(summary))
	total := 0
	for rule, count := range summary {
		rules = append(rules, redact.Hit{Rule: rule, Count: count})
		total += count
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].Rule < rules[j].Rule })

	note := "credential + entropy rules always on"
	if o.Strict {
		note += "; strict entity inversion on (allow-list " + itoa(len(o.Allowlist)) + " names)"
	} else {
		note += "; strict entity inversion off"
	}
	r.Redactions = RedactionBlock{Strict: o.Strict, Rules: rules, Total: total, Note: note}
}

func itoa(n int) string {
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

// withDefaultRedactions defensively applies the always-on credential+
// entropy rules to a copy of the model, but only when the caller has not
// already redacted (Note sentinel check below).
// copy of the model. Every writer calls it, so no export format can leak
// secrets even if the caller forgot to redact (plan §10: redaction runs at
// export/render time only; stored originals are never mutated).
func withDefaultRedactions(r Report) Report {
	// Keep exported arrays stable and isolate redaction from the caller.
	r.Events = append([]EventBlock{}, r.Events...)
	r.Entities = append([]EntityBlock{}, r.Entities...)
	r.Findings = append([]FindingBlock{}, r.Findings...)
	r.Evidence.Batches = append([]BatchBlock{}, r.Evidence.Batches...)
	r.Limitations = append([]string{}, r.Limitations...)
	if r.Case != nil {
		c := *r.Case
		r.Case = &c
	}

	if r.Redactions.Note == "" {
		// Sentinel: ApplyRedactions always stamps a non-empty Note, so an
		// empty Note means the caller has not redacted yet. Guarding keeps
		// the defensive default without clobbering caller-set metadata
		// (strict flag, per-rule counts).
		ApplyRedactions(&r, redact.Options{})
	}
	return r
}
