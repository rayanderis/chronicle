package main

// C12 end-to-end acceptance suite. These tests drive the real server
// entry point (run) in-process over loopback HTTP with synthetic
// fixtures only — the "frontend 85%" E2E flow coverage required by the
// C12 card is recorded as a checklist in docs/evidence/C12/e2e-flows.md.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// logBuf captures log output written by run() from another goroutine.
type logBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *logBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// freeAddr reserves an ephemeral loopback port and returns its address.
// The server logs the configured addr (not the bound one), so :0 would
// be unusable; we pick a real free port up front.
func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	return addr
}

// startServer runs the real server entry point in-process and returns its
// base URL. Server goroutines intentionally leak until the test binary
// exits: in-process signal.NotifyContext handlers are process-wide, so a
// per-test SIGTERM would cancel overlapping registrations and eventually
// hit the default disposition (test binary death).
func startServer(t *testing.T, extraArgs ...string) string {
	t.Helper()
	return startServerOnDB(t, filepath.Join(t.TempDir(), "chronicle.db"), extraArgs...)
}

// startServerOnDB runs the server against an explicit database path.
func startServerOnDB(t *testing.T, db string, extraArgs ...string) string {
	t.Helper()
	args := append([]string{"-addr", freeAddr(t), "-db", db}, extraArgs...)

	buf := &logBuf{}
	old := log.Writer()
	log.SetOutput(buf)

	go run(args)

	base := waitListening(t, buf)
	log.SetOutput(old)
	return base
}

func waitListening(t *testing.T, buf *logBuf) string {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		s := buf.String()
		if i := strings.Index(s, "listening on http://"); i >= 0 {
			rest := s[i+len("listening on http://"):]
			if j := strings.IndexAny(rest, " \n"); j >= 0 {
				return "http://" + rest[:j]
			}
			return "http://" + rest
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("server never logged a listening line; log=%q", buf.String())
	return ""
}

// req performs an HTTP request and returns status, body and headers.
func req(t *testing.T, method, url string, body any) (int, string, http.Header) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rdr = bytes.NewReader(b)
	}
	r, err := http.NewRequest(method, url, rdr)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

func wantStatus(t *testing.T, step string, got, want int, body string) {
	t.Helper()
	if got != want {
		t.Errorf("step %s: status = %d, want %d; body=%.200s", step, got, want, body)
	}
}

// TestC12E2EAPIFlows walks every JSON API route against a live server.
func TestC12E2EAPIFlows(t *testing.T) {
	base := startServer(t)

	// health
	code, body, _ := req(t, "GET", base+"/api/healthz", nil)
	wantStatus(t, "healthz", code, 200, body)

	// cases: list empty, create, read, patch, delete
	code, body, _ = req(t, "GET", base+"/api/cases", nil)
	wantStatus(t, "list-cases", code, 200, body)

	code, body, hdr := req(t, "POST", base+"/api/cases", map[string]any{
		"title": "E2E synthetic case", "summary": "created by E2E",
	})
	wantStatus(t, "create-case", code, 201, body)
	loc := hdr.Get("Location")
	caseID := strings.TrimPrefix(loc, "/api/cases/")
	if caseID == loc || caseID == "" {
		t.Fatalf("create-case Location header = %q", loc)
	}

	code, body, _ = req(t, "GET", base+"/api/cases/"+caseID, nil)
	wantStatus(t, "get-case", code, 200, body)

	code, body, _ = req(t, "PATCH", base+"/api/cases/"+caseID, map[string]any{"title": "renamed"})
	wantStatus(t, "patch-case", code, 200, body)

	// notes
	code, body, hdr = req(t, "POST", base+"/api/cases/"+caseID+"/notes", map[string]any{
		"author": "analyst", "body": "synthetic note",
	})
	wantStatus(t, "create-note", code, 201, body)
	noteID := strings.TrimPrefix(hdr.Get("Location"), "/api/cases/"+caseID+"/notes/")
	if noteID == "" {
		t.Fatalf("create-note Location = %q", hdr.Get("Location"))
	}

	code, body, _ = req(t, "GET", base+"/api/cases/"+caseID+"/notes", nil)
	wantStatus(t, "list-notes", code, 200, body)

	code, body, _ = req(t, "PATCH", base+"/api/cases/"+caseID+"/notes/"+noteID, map[string]any{"body": "edited note"})
	wantStatus(t, "patch-note", code, 200, body)

	code, body, _ = req(t, "DELETE", base+"/api/cases/"+caseID+"/notes/"+noteID, nil)
	if code != 200 && code != 204 {
		t.Errorf("step delete-note: status = %d, want 200/204; body=%.200s", code, body)
	}

	// import: synthetic NDJSON, then dedupe re-import
	impDir := t.TempDir()
	impPath := filepath.Join(impDir, "events.ndjson")
	var lines strings.Builder
	for i := 0; i < 3; i++ {
		lines.WriteString(fmt.Sprintf(
			`{"detail":"synthetic e2e event %d","event":"synthetic_action","src_ip":"198.51.100.%d","ts":"2026-12-14T00:0%d:00Z","user":"Synthetic User"}`+"\n", i, i+1, i))
	}
	if err := os.WriteFile(impPath, []byte(lines.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	code, body, _ = req(t, "POST", base+"/api/imports", map[string]any{"path": impPath})
	wantStatus(t, "import-new", code, 201, body)
	code, body, _ = req(t, "POST", base+"/api/imports", map[string]any{"path": impPath})
	wantStatus(t, "import-dedupe", code, 200, body)

	code, body, _ = req(t, "GET", base+"/api/imports", nil)
	wantStatus(t, "list-imports", code, 200, body)
	code, body, _ = req(t, "GET", base+"/api/imports/running", nil)
	wantStatus(t, "running-imports", code, 200, body)
	code, body, _ = req(t, "GET", base+"/api/imports/1", nil)
	wantStatus(t, "get-import", code, 200, body)

	// associate batches to the case
	code, body, _ = req(t, "POST", base+"/api/cases/"+caseID+"/associate", map[string]any{
		"batch_ids": []int64{1},
	})
	wantStatus(t, "associate", code, 200, body)

	// correlations + findings
	code, body, _ = req(t, "POST", base+"/api/cases/"+caseID+"/correlations", nil)
	wantStatus(t, "recompute-correlations", code, 200, body)
	code, body, _ = req(t, "GET", base+"/api/cases/"+caseID+"/correlations", nil)
	wantStatus(t, "list-correlations", code, 200, body)
	code, body, _ = req(t, "GET", base+"/api/cases/"+caseID+"/findings", nil)
	wantStatus(t, "list-findings", code, 200, body)

	// events + entities
	code, body, _ = req(t, "GET", base+"/api/events", nil)
	wantStatus(t, "list-events", code, 200, body)
	code, body, _ = req(t, "GET", base+"/api/events?case="+caseID, nil)
	wantStatus(t, "list-events-by-case", code, 200, body)
	code, body, _ = req(t, "GET", base+"/api/events/1/entities", nil)
	wantStatus(t, "event-entities", code, 200, body)
	code, body, _ = req(t, "GET", base+"/api/entities", nil)
	wantStatus(t, "list-entities", code, 200, body)

	// timeline
	code, body, _ = req(t, "GET", base+"/api/timeline/search", nil)
	wantStatus(t, "timeline-search", code, 200, body)
	code, body, _ = req(t, "GET", base+"/api/timeline/groups?by=day", nil)
	wantStatus(t, "timeline-groups", code, 200, body)

	// bookmarks
	code, body, _ = req(t, "POST", base+"/api/bookmarks", map[string]any{"event_id": 1, "label": "synthetic bookmark"})
	wantStatus(t, "create-bookmark", code, 201, body)
	code, body, _ = req(t, "GET", base+"/api/bookmarks", nil)
	wantStatus(t, "list-bookmarks", code, 200, body)
	code, body, _ = req(t, "DELETE", base+"/api/bookmarks/1", nil)
	if code != 200 && code != 204 {
		t.Errorf("step delete-bookmark: status = %d, want 200/204; body=%.200s", code, body)
	}

	// audit + settings + export
	code, body, _ = req(t, "GET", base+"/api/audit", nil)
	wantStatus(t, "audit", code, 200, body)
	code, body, _ = req(t, "GET", base+"/api/settings", nil)
	wantStatus(t, "settings-get", code, 200, body)
	code, body, _ = req(t, "POST", base+"/api/settings", map[string]any{"theme": "dark", "page_size": 50})
	wantStatus(t, "settings-post", code, 200, body)
	code, body, _ = req(t, "GET", base+"/api/export?format=json", nil)
	wantStatus(t, "export-json", code, 200, body)
	code, body, _ = req(t, "GET", base+"/api/export?format=csv", nil)
	wantStatus(t, "export-csv", code, 200, body)
	code, body, _ = req(t, "GET", base+"/api/export?format=bogus", nil)
	wantStatus(t, "export-bad-format", code, 400, body)

	// tombstone + soft delete
	code, body, _ = req(t, "DELETE", base+"/api/events/1", nil)
	if code != 200 && code != 204 {
		t.Errorf("step tombstone-event: status = %d, want 200/204; body=%.200s", code, body)
	}
	code, body, _ = req(t, "DELETE", base+"/api/cases/"+caseID, nil)
	if code != 200 && code != 204 {
		t.Errorf("step delete-case: status = %d, want 200/204; body=%.200s", code, body)
	}
}

// TestC12E2EPagesAndStatic walks every HTML page route and static asset.
func TestC12E2EPagesAndStatic(t *testing.T) {
	base := startServer(t)

	pages := []string{"/", "/import", "/timeline", "/findings", "/entities", "/charts", "/notes", "/settings"}
	for _, p := range pages {
		resp, err := http.Get(base + p)
		if err != nil {
			t.Fatalf("GET %s: %v", p, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Errorf("page %s: status = %d; body=%.200s", p, resp.StatusCode, string(body))
		}
		if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/html") {
			t.Errorf("page %s: content-type = %q", p, ct)
		}
	}

	for _, p := range []string{"/static/app.js", "/static/styles.css"} {
		resp, err := http.Get(base + p)
		if err != nil {
			t.Fatalf("GET %s: %v", p, err)
		}
		io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Errorf("asset %s: status = %d", p, resp.StatusCode)
		}
	}
}

// TestC12E2EReadOnly verifies the read-only guard: reads work, writes 405.
func TestC12E2EReadOnly(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "chronicle.db")
	_ = startServerOnDB(t, db) // create the schema with a writable server
	base := startServerOnDB(t, db, "-read-only")

	code, body, _ := req(t, "GET", base+"/api/cases", nil)
	wantStatus(t, "ro-list-cases", code, 200, body)

	code, body, _ = req(t, "POST", base+"/api/cases", map[string]any{"title": "nope"})
	wantStatus(t, "ro-create-case", code, 405, body)

	code, body, _ = req(t, "POST", base+"/api/settings", map[string]any{"theme": "dark"})
	wantStatus(t, "ro-settings-post", code, 405, body)
}

// TestC12RunExitCodeContract verifies the C11 exit-code contract in-process.
func TestC12RunExitCodeContract(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "chronicle.db")

	if code := run([]string{"-nope"}); code != 2 {
		t.Errorf("flag parse error: run = %d, want 2", code)
	}
	if code := run([]string{"-h"}); code != 0 {
		t.Errorf("-h: run = %d, want 0", code)
	}
	if code := run([]string{"-addr", "0.0.0.0:0", "-db", db}); code != 1 {
		t.Errorf("non-loopback addr: run = %d, want 1", code)
	}
	if code := run([]string{"-addr", "1.2.3.4:0", "-db", db}); code != 1 {
		t.Errorf("external addr: run = %d, want 1", code)
	}
	if code := run([]string{"-addr", "not-an-address", "-db", db}); code != 1 {
		t.Errorf("invalid addr: run = %d, want 1", code)
	}

	// address already in use → ListenAndServe error path → exit 1
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	addr := l.Addr().String()
	if code := run([]string{"-addr", addr, "-db", db}); code != 1 {
		t.Errorf("addr in use: run = %d, want 1", code)
	}
}

// TestC12RunAirlockManifestGate verifies the C11 manifest gate in-process:
// a valid synthetic manifest exits 0, a corrupted file exits 1.
func TestC12RunAirlockManifestGate(t *testing.T) {
	dir := t.TempDir()
	content := []byte("synthetic airlock payload\n")
	sum := sha256.Sum256(content)
	if err := os.WriteFile(filepath.Join(dir, "file1"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := filepath.Join(dir, "MANIFEST")
	line := hex.EncodeToString(sum[:]) + "  file1\n"
	if err := os.WriteFile(manifest, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}

	if code := run([]string{"-airlock-manifest", manifest, "-airlock-root", dir}); code != 0 {
		t.Errorf("valid manifest: run = %d, want 0", code)
	}

	// corrupt the payload → verification must fail
	if err := os.WriteFile(filepath.Join(dir, "file1"), []byte("tampered\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"-airlock-manifest", manifest, "-airlock-root", dir}); code != 1 {
		t.Errorf("corrupted payload: run = %d, want 1", code)
	}
}
