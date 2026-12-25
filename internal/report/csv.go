package report

import (
	"encoding/csv"
	"io"
	"strconv"
)

// csvWidth is the common record width of the CSV export. Every record —
// including the sub-section header rows — is padded to this width so that a
// default csv.Reader (FieldsPerRecord inferred from the first record) can
// parse the whole file.
const csvWidth = 13

// WriteCSV renders the RFC 4180 export: one file, four labelled sections —
// events, redactions, evidence appendix, limitations — separated by their
// header rows. The events section uses the natural 13-column schema
// (id,occurred_at,time_start,time_end,precision,kind,actor,action,outcome,
// raw_text,source_locator,source_batch,content_hash); the other three
// sections carry their own header row followed by data rows, all padded to
// csvWidth so the file stays machine-parseable end to end.
// Fields are quoted per RFC 4180: CRLF record terminator, doubled quotes,
// embedded newlines inside quoted fields.
func WriteCSV(w io.Writer, r Report) error {
	r = withDefaultRedactions(r)
	records := [][]string{padCSV(
		"id", "occurred_at", "time_start", "time_end", "precision",
		"kind", "actor", "action", "outcome", "raw_text",
		"source_locator", "source_batch", "content_hash",
	)}
	for _, e := range r.Events {
		records = append(records, []string{
			strconv.FormatInt(e.ID, 10), e.OccurredAt,
			deref(e.TimeStart), deref(e.TimeEnd),
			e.Precision, e.Kind, e.Actor, e.Action, e.Outcome,
			e.RawText, e.Locator,
			strconv.FormatInt(e.BatchID, 10), e.ContentHash,
		})
	}
	records = append(records, padCSV("rule", "count"))
	for _, h := range r.Redactions.Rules {
		records = append(records, padCSV(h.Rule, strconv.Itoa(h.Count)))
	}
	records = append(records, padCSV(
		"batch_id", "format", "source_sha256", "status", "bytes",
		"record_count", "event_count",
	))
	for _, b := range r.Evidence.Batches {
		records = append(records, padCSV(
			strconv.FormatInt(b.ID, 10), b.Format, b.SourceSHA256,
			b.Status, strconv.FormatInt(b.Bytes, 10),
			strconv.FormatInt(b.RecordCount, 10), strconv.FormatInt(b.EventCount, 10),
		))
	}
	records = append(records, padCSV("limitation"))
	for _, l := range r.Limitations {
		records = append(records, padCSV(l))
	}

	cw := csv.NewWriter(w)
	cw.UseCRLF = true
	if err := cw.WriteAll(records); err != nil {
		return err
	}
	cw.Flush()
	return cw.Error()
}

// padCSV returns cols padded with empty fields to csvWidth.
func padCSV(cols ...string) []string {
	out := make([]string, csvWidth)
	for i := range out {
		out[i] = ""
	}
	copy(out, cols)
	return out
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
