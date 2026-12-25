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

// Combined log format:
// IP - - [14/Dec/2026:00:14:00 +0000] "GET /portal/login HTTP/1.1" 301 7424 "ref" "ua"
var reWebLine = regexp.MustCompile(`^(\S+) (\S+) (\S+) \[([^\]]+)\] "([^"]*)" (\d{3}) (\d+|-) "([^"]*)" "([^"]*)"`)

func (imp *importer) parseWebAccess(r io.Reader) error {
	br := bufio.NewReaderSize(r, int(imp.opts.MaxLineBytes))
	lineNo := int64(0)
	for {
		line, err := readLine(br, imp.opts.MaxLineBytes)
		lineNo++
		trimmed := strings.TrimRight(line, "\r\n")
		if strings.TrimSpace(trimmed) != "" {
			imp.parseWebLine(strings.TrimSpace(trimmed), lineNo)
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

func (imp *importer) parseWebLine(line string, lineNo int64) {
	locator := fmt.Sprintf("line:%d", lineNo)
	m := reWebLine.FindStringSubmatch(line)
	if m == nil {
		imp.quarantine(locator, "line does not match combined log format")
		return
	}
	ip := m[1]
	remoteUser := m[3]
	t, err := parseWebTime(m[4])
	if err != nil {
		imp.quarantine(locator, fmt.Sprintf("bad timestamp: %v", err))
		return
	}
	prec := precForParsed(t)
	occ := renderFixedUTC(t)
	start, end := uncertaintyInterval(t, prec)
	status, _ := strconv.Atoi(m[6])
	actor := ip
	if remoteUser != "" && remoteUser != "-" {
		actor = remoteUser
	}
	ev := store.Event{
		OccurredAt:    occ,
		TimePrecision: prec,
		TimeStart:     start,
		TimeEnd:       end,
		Kind:          "web",
		Actor:         actor,
		Action:        m[5], // request line
		Outcome:       strconv.Itoa(status),
		RawText:       line,
		Entities: extractEntities("web", map[string]string{
			"client_ip": ip,
			"user":      remoteUser,
		}),
	}
	imp.addEvent(ev, locator)
}
