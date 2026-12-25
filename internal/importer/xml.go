package importer

import (
	"bufio"
	"encoding/xml"
	"fmt"
	"io"
	"strings"

	"chronicle/internal/store"
)

// parseXML streams a SIEM export: <siem-export> root containing self-closing
// <event ts= host= user= outcome= protocol= src_ip= /> elements. encoding/xml
// decodes token-by-token; no DOM is built (plan §8: no ReadAll).
func (imp *importer) parseXML(r io.Reader) error {
	dec := xml.NewDecoder(bufio.NewReader(r))
	dec.Strict = true
	eventSeq := int64(0)
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			// Review F2: the encoding/xml Decoder is sticky-on-error — once
			// it errors, Token() returns the same error forever, so a
			// continue-on-error loop spins. A structurally broken export is
			// a file-level failure (like the other parse-dispatch errors in
			// Import), not a per-record quarantine: stop and report.
			return fmt.Errorf("xml parse error after %d events: %w", eventSeq, err)
		}
		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != "event" {
			continue
		}
		eventSeq++
		attrs := map[string]string{}
		for _, a := range se.Attr {
			attrs[a.Name.Local] = strings.TrimSpace(a.Value)
		}
		locator := fmt.Sprintf("event[%d]", eventSeq)
		t, prec, err := parseRFC3339(attrs["ts"])
		if err != nil {
			imp.quarantine(locator, fmt.Sprintf("bad timestamp: %v", err))
			continue
		}
		occ := renderFixedUTC(t)
		start, end := uncertaintyInterval(t, prec)
		outcome := attrs["outcome"]
		kind := "firewall"
		if outcome == "" {
			kind = "app"
		}
		ev := store.Event{
			OccurredAt:    occ,
			TimePrecision: prec,
			TimeStart:     start,
			TimeEnd:       end,
			Kind:          kind,
			Actor:         attrs["user"],
			Action:        attrs["protocol"],
			Outcome:       outcome,
			RawText:       attrs["src_ip"],
			Entities: extractEntities("xml", map[string]string{
				"user":   attrs["user"],
				"host":   attrs["host"],
				"src_ip": attrs["src_ip"],
			}),
		}
		imp.addEvent(ev, locator)
	}
	return nil
}
