package importer

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"chronicle/internal/store"
)

var fixturesDir = func() string {
	// internal/importer -> repo root -> fixtures/datasets
	wd, err := os.Getwd()
	if err != nil {
		panic(err)
	}
	return filepath.Join(filepath.Dir(filepath.Dir(wd)), "fixtures", "datasets")
}()

func fixedNow() time.Time {
	return time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
}

func openStore(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(store.Options{
		Path: filepath.Join(t.TempDir(), "chronicle.db"),
		Now:  fixedNow,
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func sha256File(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatalf("hash %s: %v", path, err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func countLines(t *testing.T, path string) int {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer f.Close()
	br := bufio.NewReader(f)
	n := 0
	for {
		_, err := br.ReadString('\n')
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		n++
	}
	return n
}

// TestDetectFormats pins extension-based detection for all importer formats.
func TestDetectFormats(t *testing.T) {
	cases := map[string]string{
		"a.csv": "csv", "b.jsonl": "jsonl", "c.ndjson": "jsonl",
		"d.json": "json", "e.xml": "xml", "f.log": "", "g.txt": "",
	}
	for name, want := range cases {
		if got := Detect(name); got != want {
			t.Errorf("Detect(%s) = %q, want %q", name, got, want)
		}
	}
}

// TestSniffFallback verifies content sniffing for extension-less logs.
func TestSniffFallback(t *testing.T) {
	lines := map[string]string{
		"<81>1 2026-12-14T00:13:00Z db-01 cron 8440 JOB_FAIL - msg":                  "syslog",
		"Dec 14 00:07:00 db-01 sshd[443]: Failed password for x":                     "authlog",
		"2026-12-14T00:09:00Z fw-01 kernel: [UFW BLOCK] SRC=1.2.3.4":                 "firewall",
		`192.0.2.1 - - [14/Dec/2026:00:14:00 +0000] "GET / HTTP/1.1" 200 5 "r" "ua"`: "web",
		`{"ts":"2026-12-14T00:00:00Z","user":"x"}`:                                   "jsonl",
	}
	for line, want := range lines {
		if got := sniffLine(line); got != want {
			t.Errorf("sniffLine(%q) = %q, want %q", line, got, want)
		}
	}
}

// fixturePath resolves a dataset fixture path.
func fixturePath(rel string) string { return filepath.Join(fixturesDir, rel) }

func importFile(t *testing.T, s *store.Store, path string, mut func(*Options)) Result {
	t.Helper()
	opts := Options{EvidenceDir: filepath.Join(t.TempDir(), "evidence"), BSDYear: 2026}
	if mut != nil {
		mut(&opts)
	}
	res, err := Import(s, path, opts)
	if err != nil {
		t.Fatalf("Import(%s): %v", path, err)
	}
	return res
}

// TestImportAllFormats imports every fixture format and pins the loaded /
// quarantined counts computed independently from the source files.
func TestImportAllFormats(t *testing.T) {
	s := openStore(t)
	cases := []struct {
		fixture    string
		wantLoaded int64
		wantQuar   int64
	}{
		{"01-vpn-login-csv/vpn-login.csv", 120, 0},
		{"02-auth-events-jsonl/auth-events.jsonl", 100, 0},
		{"03-endpoint-events-json/endpoint-events.json", 90, 0},
		{"04-siem-export-xml/siem-export.xml", 80, 0},
		{"05-syslog-rfc5424/syslog.log", 70, 0},
		{"06-authlog-classic/auth.log", 80, 0},
		{"07-firewall-kernel-log/firewall-kernel.log", 75, 0},
		{"08-web-access-combined/web-access.log", 85, 0},
		{"09-tz-offset-mixed/tz-offset-mixed.jsonl", 60, 0},
	}
	for _, tc := range cases {
		res := importFile(t, s, fixturePath(tc.fixture), nil)
		if res.Reused {
			t.Errorf("%s: unexpected Reused", tc.fixture)
		}
		if res.Events != tc.wantLoaded {
			t.Errorf("%s: Loaded=%d want %d", tc.fixture, res.Events, tc.wantLoaded)
		}
		if res.Quarantined != tc.wantQuar {
			t.Errorf("%s: Quarantined=%d want %d", tc.fixture, res.Quarantined, tc.wantQuar)
		}
		if res.BatchStatus != store.BatchDone {
			t.Errorf("%s: BatchStatus=%q want %q", tc.fixture, res.BatchStatus, store.BatchDone)
		}
		if res.SourceSHA256 != sha256File(t, fixturePath(tc.fixture)) {
			t.Errorf("%s: sha mismatch", tc.fixture)
		}
	}
}

// TestImportMalformedBoundary covers dataset 10: BOM+CRLF, 6-column header,
// malformed rows must quarantine without failing the batch.
func TestImportMalformedBoundary(t *testing.T) {
	s := openStore(t)
	res := importFile(t, s, fixturePath("10-malformed-boundary/malformed-boundary.csv"), nil)
	if res.Events < 1 {
		t.Fatalf("expected valid rows to load, got %d", res.Events)
	}
	if res.Quarantined < 1 {
		t.Fatalf("expected malformed rows to quarantine, got %d", res.Quarantined)
	}
	if res.BatchStatus != store.BatchQuarantined {
		t.Errorf("BatchStatus=%q want %q", res.BatchStatus, store.BatchQuarantined)
	}
	// Every loaded row must carry a content hash and UTC timestamp.
	rows, err := s.ListEventsByBatch(res.BatchID, 1000)
	if err != nil {
		t.Fatalf("ListEventsByBatch: %v", err)
	}
	if int64(len(rows)) != res.Events {
		t.Fatalf("rows=%d loaded=%d", len(rows), res.Events)
	}
	for _, r := range rows {
		if r.ContentHash == "" {
			t.Fatalf("event %d missing content_hash", r.ID)
		}
		if !strings.HasSuffix(r.OccurredAt, "Z") {
			t.Fatalf("event %d occurred_at not UTC: %q", r.ID, r.OccurredAt)
		}
	}
}

// TestReimportIdempotent pins the batch-level short-circuit: a completed
// batch with the same source sha256 is never re-processed.
func TestReimportIdempotent(t *testing.T) {
	s := openStore(t)
	src := fixturePath("02-auth-events-jsonl/auth-events.jsonl")
	first := importFile(t, s, src, nil)
	second := importFile(t, s, src, nil)
	if !second.Reused {
		t.Fatalf("second import should short-circuit, got %+v", second)
	}
	if second.Events != 0 || second.Quarantined != 0 {
		t.Fatalf("reused import should load nothing: %+v", second)
	}
	if second.BatchID != first.BatchID {
		t.Fatalf("reused batch id mismatch")
	}
	n, err := s.CountEventsByBatch(first.BatchID)
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if int(n) != 100 {
		t.Fatalf("events=%d want 100", n)
	}
}

// TestGlobalHashDedupeAcrossBatches pins global content-hash dedupe: a
// different file (a subset) starts a new batch, but every event it carries
// is skipped as a duplicate of an event already stored from the first batch.
func TestGlobalHashDedupeAcrossBatches(t *testing.T) {
	s := openStore(t)
	src := fixturePath("02-auth-events-jsonl/auth-events.jsonl")
	first := importFile(t, s, src, nil)
	// Subset file: different content -> different sha -> new batch.
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(lines) != 100 {
		t.Fatalf("fixture has %d lines, want 100", len(lines))
	}
	other := filepath.Join(t.TempDir(), "subset.jsonl")
	if err := os.WriteFile(other, []byte(strings.Join(lines[:50], "\n")+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	second := importFile(t, s, other, nil)
	if second.Reused {
		t.Fatalf("subset file should start a new batch, got Reused")
	}
	if second.BatchID == first.BatchID {
		t.Fatalf("expected a distinct batch id")
	}
	if second.Events != 0 {
		t.Fatalf("expected global hash dedupe to skip all rows, events=%d", second.Events)
	}
	if second.Duplicates != 50 {
		t.Fatalf("duplicates=%d want 50", second.Duplicates)
	}
	n, err := s.CountEventsByBatch(first.BatchID)
	if err != nil {
		t.Fatal(err)
	}
	if int(n) != 100 {
		t.Fatalf("events=%d want 100", n)
	}
}

// TestEvidencePreserved verifies originals are byte-for-byte, mode 0444.
func TestEvidencePreserved(t *testing.T) {
	evDir := filepath.Join(t.TempDir(), "evidence")
	s := openStore(t)
	src := fixturePath("01-vpn-login-csv/vpn-login.csv")
	res := importFile(t, s, src, func(o *Options) { o.EvidenceDir = evDir })
	orig := res.StoredPath
	if orig == "" {
		orig = filepath.Join(evDir, res.SourceSHA256[:2], res.SourceSHA256, "original.csv")
	}
	data, err := os.ReadFile(orig)
	if err != nil {
		t.Fatalf("stored original missing: %v", err)
	}
	want, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != string(want) {
		t.Fatalf("stored original differs byte-for-byte")
	}
	fi, err := os.Stat(orig)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0444 {
		t.Fatalf("original mode = %v, want 0444", fi.Mode().Perm())
	}
	if res.SourceSHA256 != sha256File(t, src) {
		t.Fatalf("sha mismatch")
	}
}

// TestReadOnlyRejectsImport pins the D-6 guard: a read-only store refuses
// new imports (write path) while read paths keep working.
func TestReadOnlyRejectsImport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ro.db")
	rw, err := store.Open(store.Options{Path: path, Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Import(rw, fixturePath("02-auth-events-jsonl/auth-events.jsonl"),
		Options{EvidenceDir: t.TempDir()}); err != nil {
		t.Fatalf("first import failed: %v", err)
	}
	rw.Close()
	ro, err := store.Open(store.Options{Path: path, ReadOnly: true, Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	// A never-imported file must hit the write guard (BeginBatch).
	if _, err := Import(ro, fixturePath("05-syslog-rfc5424/syslog.log"),
		Options{EvidenceDir: t.TempDir()}); err == nil {
		t.Fatalf("expected read-only import to fail")
	}
	// Read paths still work on the read-only store.
	batches, err := ro.ListBatches()
	if err != nil {
		t.Fatalf("read path failed on RO store: %v", err)
	}
	if len(batches) != 1 {
		t.Fatalf("batches=%d want 1", len(batches))
	}
}

// TestBSDYearAssumption documents the year-less auth.log assumption.
func TestBSDYearAssumption(t *testing.T) {
	s := openStore(t)
	res := importFile(t, s, fixturePath("06-authlog-classic/auth.log"),
		func(o *Options) { o.BSDYear = 2026 })
	rows, err := s.ListEventsByBatch(res.BatchID, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 {
		t.Fatalf("no rows imported")
	}
	for _, r := range rows {
		if !strings.HasPrefix(r.OccurredAt, "2026-") {
			t.Fatalf("occurred_at=%q, want year 2026", r.OccurredAt)
		}
	}
}

// TestMaxEventsTruncation pins the safety valve.
func TestMaxEventsTruncation(t *testing.T) {
	s := openStore(t)
	res := importFile(t, s, fixturePath("02-auth-events-jsonl/auth-events.jsonl"),
		func(o *Options) { o.MaxEvents = 10 })
	if !res.Truncated {
		t.Fatalf("expected Truncated=true, got %+v", res)
	}
	if res.Events > 10 {
		t.Fatalf("loaded %d > max 10", res.Events)
	}
}

// TestCaseAssociation verifies batches can be bound to a case.
func TestCaseAssociation(t *testing.T) {
	s := openStore(t)
	c, err := s.CreateCase("C03 test case", "synthetic")
	if err != nil {
		t.Fatal(err)
	}
	res := importFile(t, s, fixturePath("02-auth-events-jsonl/auth-events.jsonl"),
		func(o *Options) { o.CaseID = c.ID })
	if res.CaseID != c.ID {
		t.Fatalf("CaseID=%d want %d", res.CaseID, c.ID)
	}
	rows, err := s.ListEventsByBatch(res.BatchID, 1000)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.CaseID == nil || *r.CaseID != c.ID {
			t.Fatalf("event case_id not associated")
		}
	}
}
