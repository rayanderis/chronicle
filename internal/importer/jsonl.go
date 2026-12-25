package importer

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"chronicle/internal/store"
)

// parseJSONL streams one JSON object per line (NDJSON). Covers datasets
// 02 (auth events) and 09 (mixed-offset timestamps). Lines that are not
// valid JSON objects are quarantined.
func (imp *importer) parseJSONL(r io.Reader) error {
	br := bufio.NewReaderSize(r, int(imp.opts.MaxLineBytes))
	lineNo := int64(0)
	for {
		line, err := readLine(br, imp.opts.MaxLineBytes)
		lineNo++
		trimmed := strings.TrimSpace(line)
		if trimmed != "" {
			imp.parseJSONLine(trimmed, lineNo)
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			imp.quarantine(fmt.Sprintf("line:%d", lineNo), fmt.Sprintf("read error: %v", err))
			break
		}
	}
	return nil
}

func (imp *importer) parseJSONLine(line string, lineNo int64) {
	locator := fmt.Sprintf("line:%d", lineNo)
	var obj map[string]any
	if err := json.Unmarshal([]byte(line), &obj); err != nil {
		imp.quarantine(locator, fmt.Sprintf("invalid JSON: %v", err))
		return
	}
	str := func(key string) string {
		if v, ok := obj[key]; ok {
			if s, ok := v.(string); ok {
				return strings.TrimSpace(s)
			}
		}
		return ""
	}
	tsRaw := str("ts")
	if tsRaw == "" {
		tsRaw = str("timestamp")
	}
	t, prec, err := parseRFC3339(tsRaw) // accepts any offset; normalizes to UTC
	if err != nil {
		imp.quarantine(locator, fmt.Sprintf("bad timestamp: %v", err))
		return
	}
	occ := renderFixedUTC(t)
	start, end := uncertaintyInterval(t, prec)
	action := str("event")
	kind := "auth"
	if action == "" {
		action = "message"
	}
	ev := store.Event{
		OccurredAt:    occ,
		TimePrecision: prec,
		TimeStart:     start,
		TimeEnd:       end,
		Kind:          kind,
		Actor:         str("user"),
		Action:        action,
		Outcome:       str("result"),
		RawText:       line,
		Entities: extractEntities("jsonl", map[string]string{
			"user":   str("user"),
			"src_ip": str("src_ip"),
			"host":   str("host"),
		}),
	}
	imp.addEvent(ev, locator)
}

// parseJSON streams a JSON document with an "events" array (dataset 03).
// The decoder is streaming: it walks tokens and never materializes the file.
func (imp *importer) parseJSON(r io.Reader) error {
	dec := json.NewDecoder(bufio.NewReader(r))
	// Walk to the "events" array without loading the document.
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("json document: %w", err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return fmt.Errorf("%w: json root must be an object", store.ErrInvalid)
	}
	foundEvents := false
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("json key: %w", err)
		}
		key, _ := keyTok.(string)
		if key != "events" {
			// Skip unknown member value (objects/arrays/strings/numbers).
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return fmt.Errorf("json skip %q: %w", key, err)
			}
			continue
		}
		foundEvents = true
		break
	}
	if !foundEvents {
		return fmt.Errorf("%w: json missing events array", store.ErrInvalid)
	}
	// Now inside the events array.
	open, err := dec.Token()
	if err != nil {
		return fmt.Errorf("json events: %w", err)
	}
	if d, ok := open.(json.Delim); !ok || d != '[' {
		return fmt.Errorf("%w: events must be an array", store.ErrInvalid)
	}
	lineNo := int64(0)
	for dec.More() {
		lineNo++
		// Only quarantine a value once its complete boundary is known.
		// A syntax error can leave the decoder at the same offset forever.
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return fmt.Errorf("json events end at item %d: %w", lineNo, err)
		}
		var obj map[string]any
		if err := json.Unmarshal(raw, &obj); err != nil {
			imp.quarantine(fmt.Sprintf("events[%d]", lineNo), fmt.Sprintf("invalid JSON: %v", err))
			continue
		}
		imp.parseEndpointEvent(obj, lineNo)
	}
	// Consume the closing bracket.
	if _, err := dec.Token(); err != nil {
		return fmt.Errorf("json events end: %w", err)
	}
	return nil
}

func (imp *importer) parseEndpointEvent(obj map[string]any, lineNo int64) {
	locator := fmt.Sprintf("events[%d]", lineNo)
	str := func(key string) string {
		if v, ok := obj[key]; ok {
			if s, ok := v.(string); ok {
				return strings.TrimSpace(s)
			}
		}
		return ""
	}
	t, prec, err := parseRFC3339(str("ts"))
	if err != nil {
		imp.quarantine(locator, fmt.Sprintf("bad timestamp: %v", err))
		return
	}
	occ := renderFixedUTC(t)
	start, end := uncertaintyInterval(t, prec)
	ev := store.Event{
		OccurredAt:    occ,
		TimePrecision: prec,
		TimeStart:     start,
		TimeEnd:       end,
		Kind:          "app",
		Actor:         str("user"),
		Action:        str("category"),
		RawText:       str("message"),
		Entities: extractEntities("jsonl", map[string]string{
			"user": str("user"),
		}),
	}
	imp.addEvent(ev, locator)
}
