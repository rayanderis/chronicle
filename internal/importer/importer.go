// Package importer implements the C03 import pipeline (plan §5):
//
//	stream -> parse -> normalize -> hash -> dedupe -> load -> quarantine
//
// Guarantees:
//   - Streaming only: no ReadAll of untrusted input (plan §8); a size cap
//     bounds per-record buffers instead of whole-file buffers.
//   - Original preservation: the source file is copied byte-for-byte into
//     evidence/<sha256>/original.<ext> and chmod 0444 before parsing; the
//     copy is verified by recomputed sha256 and recorded in
//     evidence_originals (plan D-5).
//   - Re-import idempotency: a completed batch whose source sha256 already
//     exists in a done batch short-circuits; event-level dedupe is global on
//     content_hash (tombstoned rows count, so deletes are not resurrected).
//   - Recovery: every parse failure is quarantined (import_records), never
//     fatal; an interrupted run leaves status=running; recovery is via re-import.
package importer

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"chronicle/internal/store"
)

// Options configures one Import run.
type Options struct {
	Format string // "" = auto-detect
	// EvidenceDir is where originals are preserved. Required.
	EvidenceDir string
	// MaxLineBytes bounds a single record's buffer (default 1 MiB).
	MaxLineBytes int64
	// MaxEvents caps events per batch (0 = unlimited).
	MaxEvents int64
	// CaseID, when > 0, associates the whole batch after load.
	CaseID int64
	// BSDYear supplies the year for BSD syslog timestamps lacking one
	// (0 = current UTC year at import time; documented assumption).
	BSDYear int
}

// Result summarizes one Import run.
type Result struct {
	BatchID      int64            `json:"batch_id"`
	Format       string           `json:"format"`
	SourceSHA256 string           `json:"source_sha256"`
	StoredPath   string           `json:"stored_path"`
	Bytes        int64            `json:"bytes"`
	Read         int64            `json:"bytes_read"`
	Parsed       int64            `json:"records_parsed"`
	Events       int64            `json:"events_loaded"`
	Duplicates   int64            `json:"duplicates_skipped"`
	Quarantined  int64            `json:"quarantined"`
	Truncated    bool             `json:"truncated"`
	Reused       bool             `json:"reused"`
	Stats        map[string]int64 `json:"record_status_counts"`
	BatchStatus  string           `json:"batch_status"`
	CaseID       int64            `json:"case_id"`
}

// importer holds run-scoped state.
type importer struct {
	st        *store.Store
	opts      Options
	sha       [32]byte
	hasher    io.Writer
	counter   int64
	parsed    int64
	quarined  []store.Quarantine
	quarCount int64
	truncated bool
	events    []store.Event
	maxEvents int
}

// Detect maps a filename to a format name (see detect.go).
func Detect(name string) string { return detectFormat(name) }

// Import streams srcPath into the store, preserving the original as evidence.
func Import(s *store.Store, srcPath string, opts Options) (Result, error) {
	imp := &importer{st: s, opts: opts}
	if imp.opts.MaxLineBytes <= 0 {
		imp.opts.MaxLineBytes = 1 << 20
	}
	if imp.opts.MaxEvents < 0 {
		imp.opts.MaxEvents = 0
	}
	srcPath = filepath.Clean(srcPath)
	fi, err := os.Stat(srcPath)
	if err != nil {
		return Result{}, fmt.Errorf("open source: %w", err)
	}
	if fi.IsDir() {
		return Result{}, fmt.Errorf("%w: source is a directory", store.ErrInvalid)
	}
	if imp.opts.EvidenceDir == "" {
		return Result{}, fmt.Errorf("%w: EvidenceDir required", store.ErrInvalid)
	}

	f, err := os.Open(srcPath)
	if err != nil {
		return Result{}, fmt.Errorf("open source: %w", err)
	}
	defer f.Close()

	// Streaming sha256 of the original: computed once, used for the batch
	// row, the evidence path and every event's source_sha256.
	h := sha256.New()
	tee := io.MultiWriter(h)
	if _, err := io.Copy(tee, f); err != nil {
		return Result{}, fmt.Errorf("read source: %w", err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return Result{}, fmt.Errorf("rewind source: %w", err)
	}
	copySha := hex.EncodeToString(h.Sum(nil))

	// Re-import idempotency (plan §5): a done batch with this exact sha
	// means the file was already ingested; do not duplicate work.
	if done, ok, err := s.FindDoneBatchBySHA(copySha); err != nil {
		return Result{}, err
	} else if ok {
		return imp.reuseResult(done, fi.Size()), nil
	}

	format := imp.opts.Format
	if format == "" {
		format = Detect(filepath.Base(srcPath))
		if format == "" {
			format = sniffFirstLine(srcPath)
		}
		if format == "" {
			return Result{}, fmt.Errorf("%w: cannot detect format for %s", store.ErrInvalid, srcPath)
		}
	}
	batchID, err := s.BeginBatch(format, srcPath, copySha, fi.Size())
	if err != nil {
		return Result{}, err
	}

	// Preserve the original byte-for-byte BEFORE parsing (plan D-5):
	// evidence/<sha256>/original.<ext>, chmod 0444.
	storedPath, err := imp.preserveOriginal(srcPath, copySha)
	if err != nil {
		s.FinishBatch(batchID, store.BatchFailed, statsJSON(map[string]int64{"error": 1}))
		return Result{}, err
	}
	if err := s.RecordEvidenceOriginal(batchID, storedPath, fi.Size(), copySha, filepath.Base(srcPath)); err != nil {
		s.FinishBatch(batchID, store.BatchFailed, statsJSON(map[string]int64{"error": 1}))
		return Result{}, err
	}

	// Parse + normalize by streaming the stored original.
	imp.counter = 0
	imp.parsed = 0
	imp.quarined = nil
	imp.quarCount = 0
	imp.truncated = false
	imp.events = imp.events[:0]
	if err := imp.parseFile(storedPath, format); err != nil {
		s.FinishBatch(batchID, store.BatchFailed, statsJSON(map[string]int64{"error": 1}))
		return Result{}, err
	}

	insertResults, err := s.LoadEvents(batchID, copySha, imp.events, imp.quarined)
	if err != nil {
		s.FinishBatch(batchID, store.BatchFailed, statsJSON(map[string]int64{"error": 1}))
		return Result{}, err
	}
	var loaded, dups int64
	for _, r := range insertResults {
		switch r.Status {
		case store.RecordOK:
			loaded++
		case store.RecordSkippedDup:
			dups++
		}
	}
	if err := s.RebuildFTS(); err != nil {
		s.FinishBatch(batchID, store.BatchFailed, statsJSON(map[string]int64{"error": 1}))
		return Result{}, err
	}

	status := store.BatchDone
	if imp.quarCount > 0 {
		status = store.BatchQuarantined
	}
	stats := statsJSON(map[string]int64{
		"parsed": imp.parsed, "loaded": loaded, "duplicates": dups,
		"quarantined": imp.quarCount, "truncated": boolInt(imp.truncated),
	})
	if err := s.FinishBatch(batchID, status, stats); err != nil {
		return Result{}, err
	}

	if imp.opts.CaseID > 0 && loaded > 0 {
		if _, err := s.AssociateBatchesToCase(imp.opts.CaseID, []int64{batchID}); err != nil {
			return Result{}, fmt.Errorf("associate case: %w", err)
		}
	}

	counts, err := s.CountImportRecords(batchID)
	if err != nil {
		return Result{}, err
	}
	return Result{
		BatchID: batchID, Format: format, SourceSHA256: copySha,
		StoredPath: storedPath, Bytes: fi.Size(), Read: fi.Size(),
		Parsed: imp.parsed, Events: loaded, Duplicates: dups,
		Quarantined: imp.quarCount, Truncated: imp.truncated,
		Stats: counts, BatchStatus: status, CaseID: imp.opts.CaseID,
	}, nil
}

func statsJSON(m map[string]int64) string {
	b, err := json.Marshal(m)
	if err != nil {
		return "{}"
	}
	return string(b)
}

func boolInt(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

// preserveOriginal copies srcPath byte-for-byte into
// <evidence>/<sha256>/original.<ext>, chmod 0444, and verifies the copy by
// recomputing its sha256 (plan D-5: preservation wins, originals immutable).
func (imp *importer) preserveOriginal(srcPath, copySha string) (string, error) {
	ext := strings.ToLower(filepath.Ext(srcPath))
	if ext == "" {
		ext = ".bin"
	}
	dir := filepath.Join(imp.opts.EvidenceDir, copySha)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("evidence dir: %w", err)
	}
	dst := filepath.Join(dir, "original"+ext)
	if _, err := os.Stat(dst); err == nil {
		// Already preserved: verify integrity, never rewrite.
		gotSha, err := fileSHA256(dst)
		if err != nil {
			return "", err
		}
		if gotSha != copySha {
			return "", fmt.Errorf("evidence integrity: %s sha mismatch (want %s)", dst, copySha)
		}
		return dst, nil
	}
	in, err := os.Open(srcPath)
	if err != nil {
		return "", fmt.Errorf("open source: %w", err)
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o444)
	if err != nil {
		return "", fmt.Errorf("create evidence original: %w", err)
	}
	h := sha256.New()
	w := io.MultiWriter(out, h)
	n, err := io.Copy(w, in)
	if err != nil {
		out.Close()
		os.Remove(dst)
		return "", fmt.Errorf("copy original: %w", err)
	}
	if err := out.Close(); err != nil {
		os.Remove(dst)
		return "", fmt.Errorf("close evidence original: %w", err)
	}
	if err := os.Chmod(dst, 0o444); err != nil {
		return "", fmt.Errorf("chmod evidence original: %w", err)
	}
	if hex.EncodeToString(h.Sum(nil)) != copySha {
		os.Remove(dst)
		return "", fmt.Errorf("evidence integrity: copy sha mismatch for %s", srcPath)
	}
	_ = n
	return dst, nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// reuseResult builds the Import result for an already-ingested source.
func (imp *importer) reuseResult(b store.ImportBatch, size int64) Result {
	counts, _ := imp.st.CountImportRecords(b.ID)
	return Result{
		BatchID: b.ID, Format: b.Format, SourceSHA256: b.SourceSHA256,
		Bytes: size, Read: size, Reused: true, Stats: counts, BatchStatus: b.Status, CaseID: caseIDOr(b.CaseID),
	}
}

// addEvent normalizes and buffers one event. ContentHash is computed here
// over kind|occurred_at|actor|action|outcome|raw_text (global dedupe key).
func (imp *importer) addEvent(ev store.Event, locator string) {
	imp.counter++
	imp.parsed++
	if ev.SourceLocator == "" {
		ev.SourceLocator = locator
	}
	// C04 D-10/D-11: attach uncertainty interval and extracted entities.
	// Parsers set ev.Entities for structured extraction; the generic IPv4
	// scan over RawText adds 'mentioned' refs (first-wins dedupe inside
	// addEntities keeps structured roles ahead of 'mentioned').
	if ev.Entities == nil || len(ev.Entities) == 0 {
		ev.Entities = scanIPv4InText(ev.RawText)
	} else {
		ev.Entities = addEntities(ev.Entities, scanIPv4InText(ev.RawText)...)
	}
	if ev.ContentHash == "" {
		ev.ContentHash = contentHash(ev)
	}
	if imp.opts.MaxEvents > 0 && int64(len(imp.events)) >= imp.opts.MaxEvents {
		imp.truncated = true
		return
	}
	imp.events = append(imp.events, ev)
}

func contentHash(ev store.Event) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s|%s|%s|%s|%s|%s", ev.Kind, ev.OccurredAt, ev.Actor, ev.Action, ev.Outcome, ev.RawText)
	return hex.EncodeToString(h.Sum(nil))
}

// quarantine records one failed source record (never fatal; plan §5).
func (imp *importer) quarantine(locator, reason string) {
	imp.quarCount++
	if len(imp.quarined) < 10000 {
		imp.quarined = append(imp.quarined, store.Quarantine{Locator: locator, Reason: reason})
	}
}

// parseFile streams the stored original through the format parser.
func (imp *importer) parseFile(path, format string) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open stored original: %w", err)
	}
	defer f.Close()
	switch format {
	case "csv":
		return imp.parseCSV(f)
	case "jsonl":
		return imp.parseJSONL(f)
	case "json":
		return imp.parseJSON(f)
	case "xml":
		return imp.parseXML(f)
	case "syslog":
		return imp.parseSyslogRFC5424(f)
	case "authlog":
		return imp.parseBSDAuthLog(f)
	case "firewall":
		return imp.parseFirewall(f)
	case "web":
		return imp.parseWebAccess(f)
	default:
		return fmt.Errorf("%w: unknown format %q", store.ErrInvalid, format)
	}
}

// caseIDOr dereferences an optional case id.
func caseIDOr(p *int64) int64 {
	if p == nil {
		return 0
	}
	return *p
}
