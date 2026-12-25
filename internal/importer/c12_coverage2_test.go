package importer

import (
	"errors"
	"sort"
	"strings"
	"testing"
)

// c12FailReader supplies data then fails with a synthetic non-EOF error,
// exercising the read-error quarantine branches of the streaming parsers.
type c12FailReader struct {
	data []byte
	pos  int
}

func (r *c12FailReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, errors.New("synthetic read failure")
	}
	n := copy(p, r.data[r.pos:])
	r.pos += n
	return n, nil
}

func c12NewImporter() *importer {
	return &importer{opts: Options{MaxLineBytes: 1 << 20}}
}

// TestC12ParseJSONLineQuarantine covers parseJSONLine quarantine branches:
// invalid JSON, unparseable timestamp, and the "timestamp" key fallback.
func TestC12ParseJSONLineQuarantine(t *testing.T) {
	imp := c12NewImporter()
	imp.parseJSONLine("not json at all", 1)
	imp.parseJSONLine(`{"ts":"not-a-timestamp"}`, 2)
	imp.parseJSONLine(`{"timestamp":"2026-10-10T10:00:00Z","user":"alice","event":"login","result":"success","src_ip":"10.1.2.3","host":"vm99"}`, 3)
	if imp.quarCount != 2 {
		t.Fatalf("quarCount=%d want 2", imp.quarCount)
	}
	if len(imp.events) != 1 {
		t.Fatalf("events=%d want 1", len(imp.events))
	}
}

// TestC12ParseXMLBadTimestamp covers the XML parser quarantine branch for an
// unparseable timestamp plus a valid sibling event.
func TestC12ParseXMLBadTimestamp(t *testing.T) {
	imp := c12NewImporter()
	doc := `<siem-export><event ts="not-a-timestamp" host="vm99" /><event ts="2026-10-10T10:00:00Z" host="vm99" user="alice" outcome="ok" src_ip="10.9.8.7" /></siem-export>`
	if err := imp.parseXML(strings.NewReader(doc)); err != nil {
		t.Fatalf("parseXML: %v", err)
	}
	if imp.quarCount != 1 {
		t.Fatalf("quarCount=%d want 1", imp.quarCount)
	}
	if len(imp.events) != 1 {
		t.Fatalf("events=%d want 1", len(imp.events))
	}
}

// TestC12ReadErrorQuarantine exercises the read-error quarantine branch of
// each streaming line parser using a synthetic failing reader.
func TestC12ReadErrorQuarantine(t *testing.T) {
	valid := "<34>1 2026-10-10T10:00:00Z vm99 sshd 1234 - - synthetic probe line\n"
	parsers := map[string]func(*importer, *c12FailReader) error{
		"syslog-rfc5424": func(i *importer, r *c12FailReader) error { return i.parseSyslogRFC5424(r) },
		"bsd-authlog":    func(i *importer, r *c12FailReader) error { return i.parseBSDAuthLog(r) },
		"firewall":       func(i *importer, r *c12FailReader) error { return i.parseFirewall(r) },
		"jsonl":          func(i *importer, r *c12FailReader) error { return i.parseJSONL(r) },
	}
	names := make([]string, 0, len(parsers))
	for name := range parsers {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		imp := c12NewImporter()
		r := &c12FailReader{data: []byte(valid)}
		if err := parsers[name](imp, r); err != nil {
			t.Fatalf("%s: unexpected error: %v", name, err)
		}
		if imp.quarCount == 0 {
			t.Fatalf("%s: read-error quarantine branch not reached", name)
		}
	}
}

// TestC12CSVHeaderErrors covers parseCSV header failure paths: empty input
// (immediate EOF), synthetic read failure, missing timestamp column, and a
// row with an unparseable timestamp (quarantined, never fatal).
func TestC12CSVHeaderErrors(t *testing.T) {
	imp := c12NewImporter()
	if err := imp.parseCSV(strings.NewReader("")); err != nil {
		t.Fatalf("empty csv: %v", err)
	}
	if imp.quarCount != 0 || len(imp.events) != 0 {
		t.Fatalf("empty csv produced quar=%d events=%d", imp.quarCount, len(imp.events))
	}

	imp2 := c12NewImporter()
	if err := imp2.parseCSV(&c12FailReader{}); err == nil || !strings.Contains(err.Error(), "csv header") {
		t.Fatalf("csv header error = %v", err)
	}

	imp3 := c12NewImporter()
	if err := imp3.parseCSV(strings.NewReader("foo,bar\n1,2\n")); err == nil || !strings.Contains(err.Error(), "missing timestamp") {
		t.Fatalf("missing timestamp column error = %v", err)
	}

	imp4 := c12NewImporter()
	if err := imp4.parseCSV(strings.NewReader("timestamp,host\nnot-a-time,vm99\n")); err != nil {
		t.Fatalf("csv bad-ts row: %v", err)
	}
	if imp4.quarCount == 0 {
		t.Fatalf("csv row quarantine not reached")
	}
}
