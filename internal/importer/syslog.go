package importer

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"

	"chronicle/internal/store"
)

// RFC 5424: <PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [SD-ID ...] MSG
// Review F8: SD-field parsing is simplified (regex captures PROCID but not SD elements);
// HOSTNAME is captured by the regex but discarded (not stored in Event). Acceptable for
// synthetic fixtures; production use would require storing hostname in a separate field.
var reRFC5424Line = regexp.MustCompile(`^<(\d{1,3})>1 (\S+) (\S+) (\S+) (\S+) (\S+)(?: \[(\d+)\])? (.*)$`)

// BSD auth.log: "Dec 14 00:07:00 hostname process[pid]: message"
var reBSDLine = regexp.MustCompile(`^([A-Z][a-z]{2}) +(\d{1,2}) (\d{2}:\d{2}:\d{2}) (\S+) ([\w./-]+)(?:\[(\d+)\])?: (.*)$`)

// parseSyslogRFC5424 streams RFC 5424 syslog lines (dataset 05).
func (imp *importer) parseSyslogRFC5424(r io.Reader) error {
	br := bufio.NewReaderSize(r, int(imp.opts.MaxLineBytes))
	lineNo := int64(0)
	for {
		line, err := readLine(br, imp.opts.MaxLineBytes)
		lineNo++
		trimmed := strings.TrimRight(line, "\r\n")
		if strings.TrimSpace(trimmed) != "" {
			imp.parseRFC5424Line(strings.TrimSpace(trimmed), lineNo)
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

func (imp *importer) parseRFC5424Line(line string, lineNo int64) {
	locator := fmt.Sprintf("line:%d", lineNo)
	m := reRFC5424Line.FindStringSubmatch(line)
	if m == nil {
		imp.quarantine(locator, "line does not match RFC 5424 syslog")
		return
	}
	pri, _ := strconv.Atoi(m[1])
	if pri > 191 {
		imp.quarantine(locator, fmt.Sprintf("invalid PRI %d", pri))
		return
	}
	t, prec, err := parseRFC3339(m[2])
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
		Kind:          "syslog",
		Actor:         m[4], // APP-NAME
		Action:        m[6], // MSGID
		Outcome:       "",
		RawText:       line,
		Entities: extractEntities("syslog", map[string]string{
			"host": m[3], // HOSTNAME (C03 F8 discarded field, now used)
		}),
	}
	imp.addEvent(ev, locator)
}

// parseBSDAuthLog streams classic BSD syslog auth.log lines (dataset 06).
// The year is not present in the source; Options.BSDYear supplies it
// (documented assumption; tests pin 2026).
func (imp *importer) parseBSDAuthLog(r io.Reader) error {
	year := imp.opts.BSDYear
	if year == 0 {
		year = defaultBSDYear()
	}
	br := bufio.NewReaderSize(r, int(imp.opts.MaxLineBytes))
	lineNo := int64(0)
	for {
		line, err := readLine(br, imp.opts.MaxLineBytes)
		lineNo++
		trimmed := strings.TrimRight(line, "\r\n")
		if strings.TrimSpace(trimmed) != "" {
			imp.parseBSDLine(strings.TrimSpace(trimmed), lineNo, year)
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

func (imp *importer) parseBSDLine(line string, lineNo int64, year int) {
	locator := fmt.Sprintf("line:%d", lineNo)
	m := reBSDLine.FindStringSubmatch(line)
	if m == nil {
		imp.quarantine(locator, "line does not match BSD syslog auth format")
		return
	}
	t, err := parseBSDTime(m[1]+" "+m[2]+" "+m[3], year)
	if err != nil {
		imp.quarantine(locator, fmt.Sprintf("bad timestamp: %v", err))
		return
	}
	prec := precForParsed(t)
	occ := renderFixedUTC(t)
	start, end := uncertaintyInterval(t, prec)
	ev := store.Event{
		OccurredAt:    occ,
		TimePrecision: prec,
		TimeStart:     start,
		TimeEnd:       end,
		Kind:          "auth",
		Actor:         m[5], // process name (e.g. sshd)
		Action:        "",
		Outcome:       "",
		RawText:       line,
		Entities: extractEntities("auth", map[string]string{
			"host": m[4], // HOSTNAME
			"user": bsdAuthUser(m[7]),
		}),
	}
	imp.addEvent(ev, locator)
}
