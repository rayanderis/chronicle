package importer

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"strings"

	"chronicle/internal/store"
)

// Firewall/kernel lines look like:
//
//	2026-12-14T00:09:00Z fw-01 kernel: [UFW BLOCK] IN=eth0 OUT= MAC=... SRC=... DST=... PROTO=tcp SPT=... DPT=...
//
// The leading timestamp+host is parsed strictly; the kernel tail is captured
// as key=value pairs for C04 entity extraction.
var reFWHead = regexp.MustCompile(`^(\S+) (\S+) kernel: (.*)$`)

func (imp *importer) parseFirewall(r io.Reader) error {
	br := bufio.NewReaderSize(r, int(imp.opts.MaxLineBytes))
	lineNo := int64(0)
	for {
		line, err := readLine(br, imp.opts.MaxLineBytes)
		lineNo++
		trimmed := strings.TrimRight(line, "\r\n")
		if strings.TrimSpace(trimmed) != "" {
			imp.parseFWLine(strings.TrimSpace(trimmed), lineNo)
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

func (imp *importer) parseFWLine(line string, lineNo int64) {
	locator := fmt.Sprintf("line:%d", lineNo)
	m := reFWHead.FindStringSubmatch(line)
	if m == nil {
		imp.quarantine(locator, "line does not match firewall kernel format")
		return
	}
	t, prec, err := parseRFC3339(m[1])
	if err != nil {
		imp.quarantine(locator, fmt.Sprintf("bad timestamp: %v", err))
		return
	}
	occ := renderFixedUTC(t)
	start, end := uncertaintyInterval(t, prec)
	tail := m[3]
	kv := parseKV(tail)
	src := kv["SRC"]
	if src == "" {
		src = kv["SOURCE"]
	}
	dst := kv["DST"]
	if dst == "" {
		dst = kv["DEST"]
	}
	action := ""
	if b := extractBracket(tail); b != "" {
		action = b
	}
	ev := store.Event{
		OccurredAt:    occ,
		TimePrecision: prec,
		TimeStart:     start,
		TimeEnd:       end,
		Kind:          "firewall",
		Actor:         src,
		Action:        action,
		Outcome:       "",
		RawText:       line,
		Entities: extractEntities("firewall", map[string]string{
			"src_ip": src,
			"dst_ip": dst,
			"host":   m[2],
		}),
	}
	imp.addEvent(ev, locator)
}

// parseKV extracts simple key=value tokens (SPACE-separated, values without
// spaces) from a kernel log tail.
func parseKV(s string) map[string]string {
	out := map[string]string{}
	for _, field := range strings.Fields(s) {
		if i := strings.IndexByte(field, '='); i > 0 {
			out[field[:i]] = field[i+1:]
		}
	}
	return out
}

func extractBracket(s string) string {
	start := strings.IndexByte(s, '[')
	if start < 0 {
		return ""
	}
	rest := s[start+1:]
	end := strings.IndexByte(rest, ']')
	if end < 0 {
		return ""
	}
	return rest[:end]
}
