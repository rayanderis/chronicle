package importer

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Format names (plan §5 format matrix):
//
//	csv       comma-separated with header (incl. BOM/CRLF variant)
//	jsonl     one JSON object per line (NDJSON)
//	json      JSON document with an "events" array
//	xml       <siem-export> with <event> elements (attributes)
//	syslog    RFC 5424 syslog (<PRI>1 TS HOST APP PID MSGID [SD] MSG)
//	authlog   classic BSD syslog auth.log (no year, pid[nn]: msg)
//	firewall  kernel/UFW style (SRC=/DST=/PROTO= key=value tail)
//	web       combined log format (ip - - [ts] "req" status bytes "ref" "ua")
func detectFormat(name string) string {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".csv":
		return "csv"
	case ".jsonl", ".ndjson":
		return "jsonl"
	case ".json":
		return "json"
	case ".xml":
		return "xml"
	case ".log":
		return "" // content-sniffed
	default:
		return ""
	}
}

var (
	reRFC5424   = regexp.MustCompile(`^<\d{1,3}>1 \d{4}-\d{2}-\d{2}T`)
	reBSDSyslog = regexp.MustCompile(`^[A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2} \S+ \w[\w-]*(\[\d+\])?:`)
	reFirewall  = regexp.MustCompile(`\bkernel:.*\bSRC=`)
	reWebAccess = regexp.MustCompile(`^\d{1,3}(\.\d{1,3}){3} \S+ \S+ \[[^\]]+\] "[^"]*" \d{3} \d+`)
)

// sniffFirstLine classifies extension-less log files by content.
func sniffFirstLine(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	br := bufio.NewReader(f)
	for i := 0; i < 64; i++ {
		line, err := br.ReadString('\n')
		if len(strings.TrimSpace(line)) > 0 {
			return sniffLine(line)
		}
		if err != nil {
			break
		}
	}
	return ""
}

func sniffLine(line string) string {
	line = strings.TrimRight(line, "\r\n")
	if reRFC5424.MatchString(line) {
		return "syslog"
	}
	if reBSDSyslog.MatchString(line) {
		return "authlog"
	}
	if reFirewall.MatchString(line) {
		return "firewall"
	}
	if reWebAccess.MatchString(line) {
		return "web"
	}
	if strings.HasPrefix(line, "{") {
		return "jsonl"
	}
	return ""
}
