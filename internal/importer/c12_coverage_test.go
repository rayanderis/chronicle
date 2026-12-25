package importer

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"chronicle/internal/store"
)

// C12 coverage tests: pure Go, synthetic fixtures only. Target: package
// statement coverage >= 90% (plan section 12).

func writeC12Fixture(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestC12DefaultBSDYear pins the documented BSD year assumption.
func TestC12DefaultBSDYear(t *testing.T) {
	if got, want := defaultBSDYear(), time.Now().UTC().Year(); got != want {
		t.Fatalf("defaultBSDYear() = %d, want %d", got, want)
	}
}

// TestC12ParseWebTime covers valid and invalid combined-log timestamps.
func TestC12ParseWebTime(t *testing.T) {
	got, err := parseWebTime("10/Oct/2026:13:55:36 +0000")
	if err != nil {
		t.Fatalf("valid: %v", err)
	}
	if got.UTC().Year() != 2026 || got.UTC().Month() != time.October {
		t.Fatalf("parsed %v", got)
	}
	if _, err := parseWebTime("not a timestamp"); err == nil {
		t.Fatal("invalid timestamp must error")
	}
}

// TestC12ReadLineLimit covers readLine limit branches and min64.
func TestC12ReadLineLimit(t *testing.T) {
	if min64(1, 2) != 1 || min64(2, 1) != 1 || min64(-5, 3) != -5 {
		t.Fatal("min64 branches")
	}
	br := bufio.NewReader(strings.NewReader("short line\nsecond line\n"))
	line, err := readLine(br, 1024)
	if err != nil || line != "short line" {
		t.Fatalf("first line: %q %v", line, err)
	}
	line, err = readLine(br, 5)
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("over-limit line must error, got %q %v", line, err)
	}
	br2 := bufio.NewReader(strings.NewReader("x"))
	line, err = readLine(br2, 0)
	if err != nil || line != "x" {
		t.Fatalf("default limit: %q %v", line, err)
	}
	br3 := bufio.NewReader(strings.NewReader(""))
	if _, err := readLine(br3, 1024); err != io.EOF {
		t.Fatalf("empty: %v", err)
	}
}

// TestC12FileSHA256 covers hashing an existing file and a missing path.
func TestC12FileSHA256(t *testing.T) {
	dir := t.TempDir()
	p := writeC12Fixture(t, dir, "data.bin", "abc")
	got, err := fileSHA256(p)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	const want = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	if got != want {
		t.Fatalf("sha mismatch: %s", got)
	}
	if _, err := fileSHA256(filepath.Join(dir, "missing.bin")); err == nil {
		t.Fatal("missing file must error")
	}
}

// TestC12SniffFirstLine covers content sniffing for every format plus
// unknown and missing inputs.
func TestC12SniffFirstLine(t *testing.T) {
	dir := t.TempDir()
	cases := []struct{ name, content, want string }{
		{"syslog", "<13>1 2026-10-10T10:00:00Z host app 123 msgid msg", "syslog"},
		{"authlog", "Oct 10 10:00:00 host sshd[123]: msg", "authlog"},
		{"firewall", "2026-10-10T10:00:00Z host kernel: SRC=10.0.0.1 DST=10.0.0.2", "firewall"},
		{"web", `10.0.0.1 - - [10/Oct/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 12 "-" "-"`, "web"},
		{"jsonl", `{"ts":"2026-10-10T10:00:00Z"}`, "jsonl"},
		{"unknown", "this is not a log line", ""},
		{"empty", "", ""},
	}
	for _, tc := range cases {
		p := writeC12Fixture(t, dir, tc.name+".log", tc.content+"\n")
		if got := sniffFirstLine(p); got != tc.want {
			t.Fatalf("sniff %s: got %q want %q", tc.name, got, tc.want)
		}
	}
	if got := sniffFirstLine(filepath.Join(dir, "missing.log")); got != "" {
		t.Fatalf("missing file: %q", got)
	}
}

// TestC12ExtractBracket covers the bracket extractor branches.
func TestC12ExtractBracket(t *testing.T) {
	if got := extractBracket("no brackets"); got != "" {
		t.Fatalf("no bracket: %q", got)
	}
	if got := extractBracket("open [only"); got != "" {
		t.Fatalf("unclosed: %q", got)
	}
	if got := extractBracket("blocked [BLOCK] tail"); got != "BLOCK" {
		t.Fatalf("bracket: %q", got)
	}
}

// TestC12StatsJSONAndCaseIDOr covers the stats helper and pointer deref.
func TestC12StatsJSONAndCaseIDOr(t *testing.T) {
	if caseIDOr(nil) != 0 {
		t.Fatal("nil case id")
	}
	v := int64(7)
	if caseIDOr(&v) != 7 {
		t.Fatal("ptr case id")
	}
	got := statsJSON(map[string]int64{"parsed": 1, "loaded": 2})
	var back map[string]int64
	if err := json.Unmarshal([]byte(got), &back); err != nil {
		t.Fatalf("statsJSON %q: %v", got, err)
	}
	if back["parsed"] != 1 || back["loaded"] != 2 {
		t.Fatalf("stats roundtrip: %q", got)
	}
}

// TestC12ParseJSONBranches covers parseJSON structural error branches.
func TestC12ParseJSONBranches(t *testing.T) {
	imp := &importer{}
	cases := []struct{ name, doc, wantErr string }{
		{"root not object", `[1,2]`, "json root must be an object"},
		{"missing events", `{"foo":1}`, "json missing events array"},
		{"events not array", `{"events":5}`, "events must be an array"},
		{"truncated doc", `{"events":[`, "json events end"},
		{"malformed doc", `not json`, "json document"},
	}
	for _, tc := range cases {
		err := imp.parseJSON(strings.NewReader(tc.doc))
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Fatalf("%s: got %v, want %q", tc.name, err, tc.wantErr)
		}
	}
}

// TestC12ParseJSONValidAndQuarantine covers the happy path plus per-event
// quarantine (bad ts, missing ts) and unknown-member skipping.
func TestC12ParseJSONValidAndQuarantine(t *testing.T) {
	imp := &importer{}
	doc := `{"meta":{"batch":1},"events":[{"ts":"2026-10-10T10:00:00Z","user":"alice","category":"login","message":"ok"},{"ts":"bad"},{"user":"bob"}]}`
	if err := imp.parseJSON(strings.NewReader(doc)); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(imp.events) != 1 {
		t.Fatalf("events: %d", len(imp.events))
	}
	if len(imp.quarined) != 2 {
		t.Fatalf("quarantine: %d", len(imp.quarined))
	}
}

// TestC12LineParserQuarantineBranches covers each line parser reject path:
// regex miss, bad timestamp, and one valid line per parser.
func TestC12LineParserQuarantineBranches(t *testing.T) {
	imp := &importer{}
	// RFC 5424: regex miss, PRI above 191, bad timestamp, valid line.
	imp.parseRFC5424Line("garbage", 1)
	imp.parseRFC5424Line("<200>1 2026-10-10T10:00:00Z host app 123 msgid msg", 2)
	imp.parseRFC5424Line("<13>1 notatimestamp host app 123 msgid msg", 3)
	imp.parseRFC5424Line("<13>1 2026-10-10T10:00:00Z host app 123 msgid msg", 4)
	// BSD auth: regex miss, bad timestamp, valid line.
	imp.parseBSDLine("garbage", 1, 2026)
	imp.parseBSDLine("Xyz 99 99:99:99 host sshd: msg", 2, 2026)
	imp.parseBSDLine("Oct 10 10:00:00 host sshd[123]: msg", 3, 2026)
	// Web combined: regex miss, bad timestamp, valid line.
	imp.parseWebLine("garbage", 1)
	imp.parseWebLine(`10.0.0.1 - - [notatimestamp] "GET / HTTP/1.1" 200 12 "-" "-"`, 2)
	imp.parseWebLine(`10.0.0.1 - - [10/Oct/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 12 "-" "-"`, 3)
	// Firewall: regex miss, bad timestamp, valid line.
	imp.parseFWLine("garbage", 1)
	imp.parseFWLine("notatime host kernel: SRC=10.0.0.1", 2)
	imp.parseFWLine("2026-10-10T10:00:00Z host kernel: SRC=10.0.0.1 DST=10.0.0.2 [BLOCK]", 3)
	if imp.quarCount != 9 {
		t.Fatalf("quarantined %d, want 9", imp.quarCount)
	}
	if len(imp.events) != 4 {
		t.Fatalf("events %d, want 4", len(imp.events))
	}
}

// TestC12ParseEndpointEventBranches covers the str() helper paths.
func TestC12ParseEndpointEventBranches(t *testing.T) {
	imp := &importer{}
	imp.parseEndpointEvent(map[string]any{"user": "bob"}, 1)
	imp.parseEndpointEvent(map[string]any{"ts": 42}, 2)
	imp.parseEndpointEvent(map[string]any{"ts": "2026-10-10T10:00:00Z", "user": "alice", "category": "login", "message": "ok"}, 3)
	imp.parseEndpointEvent(map[string]any{"ts": "2026-10-10T10:00:00Z", "user": 7, "category": []string{}, "message": true}, 4)
	if imp.quarCount != 2 {
		t.Fatalf("quarantine %d want 2", imp.quarCount)
	}
	if len(imp.events) != 2 {
		t.Fatalf("events %d want 2", len(imp.events))
	}
}

// TestC12ImportErrorBranches covers Import validation and reuse paths.
func TestC12ImportErrorBranches(t *testing.T) {
	s := openStore(t)
	dir := t.TempDir()
	evDir := filepath.Join(dir, "evidence")
	if _, err := Import(s, filepath.Join(dir, "missing.csv"), Options{EvidenceDir: evDir}); err == nil || !strings.Contains(err.Error(), "open source") {
		t.Fatalf("missing: %v", err)
	}
	if _, err := Import(s, dir, Options{EvidenceDir: evDir}); err == nil || !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("dir: %v", err)
	}
	if _, err := Import(s, writeC12Fixture(t, dir, "a.csv", "h\n"), Options{}); err == nil || !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("evdir: %v", err)
	}
	p := writeC12Fixture(t, dir, "noext", "this is not a log line\n")
	if _, err := Import(s, p, Options{EvidenceDir: evDir}); err == nil || !strings.Contains(err.Error(), "cannot detect format") {
		t.Fatalf("detect: %v", err)
	}
	webLog := writeC12Fixture(t, dir, "access.log", `10.0.0.1 - - [10/Oct/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 12 "-" "-"`+"\n")
	res, err := Import(s, webLog, Options{Format: "web", EvidenceDir: evDir, MaxLineBytes: 5})
	if err != nil {
		t.Fatalf("maxlinebytes: %v", err)
	}
	if res.Quarantined != 1 || res.Events != 0 {
		t.Fatalf("stats: %+v", res)
	}
	resClean, err := Import(s, webLog, Options{Format: "web", EvidenceDir: evDir})
	if err != nil {
		t.Fatalf("clean import: %v", err)
	}
	if resClean.Events != 1 || resClean.Reused {
		t.Fatalf("clean stats: %+v", resClean)
	}
	res2, err := Import(s, webLog, Options{Format: "web", EvidenceDir: evDir})
	if err != nil {
		t.Fatalf("reimport: %v", err)
	}
	if !res2.Reused || res2.BatchID != resClean.BatchID {
		t.Fatalf("reuse: %+v", res2)
	}
}

// TestC12PreserveOriginalIntegrity checks the store, verify, tamper,
// missing-source and mkdir-failure branches of preserveOriginal.
func TestC12PreserveOriginalIntegrity(t *testing.T) {
	dir := t.TempDir()
	src := writeC12Fixture(t, dir, "original.csv", "a,b\n1,2\n")
	gotSha, err := fileSHA256(src)
	if err != nil {
		t.Fatalf("sha: %v", err)
	}
	evDir := filepath.Join(t.TempDir(), "evidence")
	imp := &importer{opts: Options{EvidenceDir: evDir}}
	stored, err := imp.preserveOriginal(src, gotSha)
	if err != nil {
		t.Fatalf("preserve: %v", err)
	}
	again, err := imp.preserveOriginal(src, gotSha)
	if err != nil || again != stored {
		t.Fatalf("re-preserve: %v %s", err, again)
	}
	if fi, err := os.Stat(stored); err != nil || fi.Mode().Perm() != 0o444 {
		t.Fatalf("stored mode: %v", err)
	}
	if err := os.Chmod(stored, 0o644); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if err := os.WriteFile(stored, []byte("tampered"), 0o644); err != nil {
		t.Fatalf("tamper: %v", err)
	}
	if _, err := imp.preserveOriginal(src, gotSha); err == nil || !strings.Contains(err.Error(), "sha mismatch") {
		t.Fatalf("tamper verify: %v", err)
	}
	otherSha := strings.Repeat("abcdef0123456789", 4)
	if _, err := imp.preserveOriginal(filepath.Join(dir, "missing.csv"), otherSha); err == nil || !strings.Contains(err.Error(), "open source") {
		t.Fatalf("missing source: %v", err)
	}
	blocker := writeC12Fixture(t, dir, "blocker", "x")
	bad := &importer{opts: Options{EvidenceDir: filepath.Join(blocker, "sub")}}
	if _, err := bad.preserveOriginal(src, gotSha); err == nil || !strings.Contains(err.Error(), "evidence dir") {
		t.Fatalf("mkdir: %v", err)
	}
}

func TestJSONEventBoundary(t *testing.T) {
	imp := &importer{}
	if err := imp.parseJSON(strings.NewReader(`{"events":[{"ts":!]}`)); err == nil {
		t.Fatal("malformed event must stop the decoder")
	}
	imp = &importer{}
	if err := imp.parseJSON(strings.NewReader(`{"events":[7,{"ts":"2026-10-10T10:00:00Z","user":"alice","category":"login","message":"ok"}]}`)); err != nil || len(imp.events) != 1 || len(imp.quarined) != 1 {
		t.Fatalf("expected one quarantined value and one event, got %d and %d (error %v)", len(imp.quarined), len(imp.events), err)
	}
}
