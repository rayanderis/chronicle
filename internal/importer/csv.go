package importer

import (
	"bufio"
	"encoding/csv"
	"fmt"
	"io"
	"strings"

	"chronicle/internal/store"
)

// parseCSV streams a CSV with a header row. Handles UTF-8 BOM and CRLF
// (dataset 10). Rows whose timestamp column is missing or unparseable are
// quarantined, never fatal (plan §5).
func (imp *importer) parseCSV(r io.Reader) error {
	br := bufio.NewReader(r)
	rd := csv.NewReader(br)
	rd.FieldsPerRecord = -1 // tolerate short/long rows; quarantine handles them
	header, err := rd.Read()
	if err != nil {
		if err == io.EOF {
			return nil
		}
		return fmt.Errorf("csv header: %w", err)
	}
	for i := range header {
		header[i] = strings.TrimSpace(strings.TrimPrefix(header[i], "\ufeff"))
	}
	idx := map[string]int{}
	for i, name := range header {
		idx[strings.ToLower(name)] = i
	}
	tsCol, ok := idx["timestamp"]
	if !ok {
		return fmt.Errorf("%w: csv missing timestamp column (header: %v)", store.ErrInvalid, header)
	}
	col := func(row []string, name string) string {
		i, ok := idx[name]
		if !ok || i >= len(row) {
			return ""
		}
		return strings.TrimSpace(row[i])
	}
	lineNo := int64(1) // header consumed
	for {
		row, err := rd.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			// Unrecoverable CSV syntax error: quarantine the remainder as
			// one record rather than losing the batch.
			imp.quarantine(fmt.Sprintf("line:%d", lineNo+1), fmt.Sprintf("csv read error: %v", err))
			break
		}
		lineNo++
		empty := true
		for _, f := range row {
			if strings.TrimSpace(f) != "" {
				empty = false
				break
			}
		}
		if empty {
			continue // skip blank lines silently
		}
		locator := fmt.Sprintf("line:%d", lineNo)
		tsRaw := ""
		if tsCol < len(row) {
			tsRaw = strings.TrimSpace(row[tsCol])
		}
		t, prec, err := parseRFC3339(tsRaw)
		if err != nil {
			imp.quarantine(locator, fmt.Sprintf("bad timestamp: %v", err))
			continue
		}
		occ := renderFixedUTC(t)
		start, end := uncertaintyInterval(t, prec)
		refs := extractEntities("csv", map[string]string{
			"user":   col(row, "user"),
			"src_ip": col(row, "src_ip"),
			"client": col(row, "client"),
		})
		ev := store.Event{
			OccurredAt:    occ,
			TimePrecision: prec,
			TimeStart:     start,
			TimeEnd:       end,
			Kind:          "auth",
			Actor:         col(row, "user"),
			Action:        col(row, "action"),
			Outcome:       col(row, "result"),
			RawText:       strings.Join(row, ","),
			Entities:      refs,
		}
		imp.addEvent(ev, locator)
	}
	return nil
}
