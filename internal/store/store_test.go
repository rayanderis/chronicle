package store

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func touch(path string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	return f.Close()
}

func readFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	return string(b), err
}

func openRW(t *testing.T) *Store {
	t.Helper()
	s, err := Open(Options{Path: filepath.Join(t.TempDir(), "chronicle.db"), Now: fixedNow})
	if err != nil {
		t.Fatalf("open rw: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestStoreCaseCRUDLifecycle(t *testing.T) {
	s := openRW(t)

	// Create.
	c, err := s.CreateCase("  Operation Nightfall  ", "synthetic test case")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if c.ID == 0 || c.Title != "Operation Nightfall" || c.Status != StatusOpen {
		t.Fatalf("created case = %+v", c)
	}
	if c.OpenedAt != fixedNow().Format("2006-01-02T15:04:05Z07:00") {
		t.Fatalf("opened_at = %q", c.OpenedAt)
	}
	if c.ClosedAt != nil {
		t.Fatalf("closed_at should be nil for open case")
	}

	// Create validates title.
	if _, err := s.CreateCase("   ", ""); err == nil {
		t.Fatal("empty title accepted")
	}

	// Update: title/summary/status.
	updated, err := s.UpdateCase(c.ID, CaseUpdate{
		Title:   strptr("Operation Daybreak"),
		Summary: strptr("updated summary"),
		Status:  strptr(StatusClosed),
	})
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	if updated.Title != "Operation Daybreak" || updated.Summary != "updated summary" || updated.Status != StatusClosed {
		t.Fatalf("updated = %+v", updated)
	}
	if updated.ClosedAt == nil {
		t.Fatal("closed_at must be set when status=closed")
	}

	// Reopen clears closed_at.
	reopened, err := s.UpdateCase(c.ID, CaseUpdate{Status: strptr(StatusOpen)})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if reopened.ClosedAt != nil {
		t.Fatalf("closed_at must clear on reopen, got %v", *reopened.ClosedAt)
	}

	// Invalid status rejected.
	if _, err := s.UpdateCase(c.ID, CaseUpdate{Status: strptr("bogus")}); err == nil {
		t.Fatal("invalid status accepted")
	}

	// List.
	cases, err := s.ListCases(false)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(cases) != 1 || cases[0].ID != c.ID {
		t.Fatalf("list = %+v", cases)
	}

	// Soft delete: tombstone, row survives.
	if err := s.DeleteCase(c.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := s.ListCases(false); err != nil {
		t.Fatal(err)
	}
	cases, err = s.ListCases(false)
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) != 0 {
		t.Fatalf("tombstoned case still listed: %+v", cases)
	}
	ghost, err := s.GetCase(c.ID, true)
	if err != nil {
		t.Fatalf("get tombstoned: %v", err)
	}
	if ghost.DeletedAt == nil {
		t.Fatal("tombstoned case must carry deleted_at")
	}
	if _, err := s.GetCase(c.ID, false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetCase(deleted, exclude) err = %v, want ErrNotFound", err)
	}
	// Double delete → ErrNotFound (no row to tombstone).
	if err := s.DeleteCase(c.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("double delete err = %v, want ErrNotFound", err)
	}

	// Audit trail: create, update, delete — in order.
	entries, err := s.ListAudit(0)
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	for _, e := range entries {
		actions = append(actions, e.Action)
	}
	want := []string{"case.create", "case.update", "case.update", "case.delete"}
	if strings.Join(actions, ",") != strings.Join(want, ",") {
		t.Fatalf("audit actions = %v, want %v", actions, want)
	}
	if entries[0].Target != "case:1" {
		t.Fatalf("audit target = %q", entries[0].Target)
	}
	if !strings.Contains(entries[0].DetailJSON, "Operation Nightfall") {
		t.Fatalf("audit detail missing title: %s", entries[0].DetailJSON)
	}
}

func TestStoreNotesLifecycle(t *testing.T) {
	s := openRW(t)
	c, err := s.CreateCase("Note case", "")
	if err != nil {
		t.Fatal(err)
	}

	n, err := s.CreateNote(c.ID, "", "first observation")
	if err != nil {
		t.Fatalf("create note: %v", err)
	}
	if n.Author != "analyst" {
		t.Fatalf("default author = %q", n.Author)
	}
	if n.EditedAt != nil {
		t.Fatal("fresh note must have nil edited_at")
	}

	// Note on missing case → ErrNotFound (FK would also reject).
	if _, err := s.CreateNote(9999, "x", "y"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("note on missing case err = %v", err)
	}

	// Update.
	edited, err := s.UpdateNote(n.ID, "second observation")
	if err != nil {
		t.Fatalf("update note: %v", err)
	}
	if edited.Body != "second observation" || edited.EditedAt == nil {
		t.Fatalf("edited note = %+v", edited)
	}

	// History: create + edit.
	hist, err := s.NoteHistory(n.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(hist) != 2 || hist[0].Change != "create" || hist[1].Change != "edit" {
		t.Fatalf("history = %+v", hist)
	}

	// Soft delete: tombstone, history records delete.
	if err := s.DeleteNote(n.ID); err != nil {
		t.Fatalf("delete note: %v", err)
	}
	notes, err := s.ListNotes(c.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(notes) != 0 {
		t.Fatalf("tombstoned note listed: %+v", notes)
	}
	ghost, err := s.GetNote(n.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	if ghost.DeletedAt == nil {
		t.Fatal("tombstoned note must carry deleted_at")
	}
	hist, err = s.NoteHistory(n.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(hist) != 3 || hist[2].Change != "delete" {
		t.Fatalf("history after delete = %+v", hist)
	}
	// Note on tombstoned case rejected.
	if err := s.DeleteCase(c.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateNote(c.ID, "a", "b"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("note on tombstoned case err = %v, want ErrNotFound", err)
	}

	// Audit rows for note lifecycle.
	entries, err := s.ListAudit(0)
	if err != nil {
		t.Fatal(err)
	}
	var noteActions []string
	for _, e := range entries {
		if strings.HasPrefix(e.Action, "note.") {
			noteActions = append(noteActions, e.Action)
		}
	}
	want := []string{"note.create", "note.update", "note.delete"}
	if strings.Join(noteActions, ",") != strings.Join(want, ",") {
		t.Fatalf("note audit actions = %v, want %v", noteActions, want)
	}
}

func TestStoreReadOnlyMode(t *testing.T) {
	// Seed a database in read-write mode.
	rwPath := filepath.Join(t.TempDir(), "ro.db")
	seed, err := Open(Options{Path: rwPath, Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := seed.CreateCase("seed case", ""); err != nil {
		t.Fatal(err)
	}
	if err := seed.Close(); err != nil {
		t.Fatal(err)
	}

	// Read-only open: reads work, every write fails with ErrReadOnly.
	ro, err := Open(Options{Path: rwPath, ReadOnly: true, Now: fixedNow})
	if err != nil {
		t.Fatalf("open ro: %v", err)
	}
	defer ro.Close()
	if !ro.ReadOnly() {
		t.Fatal("ReadOnly() = false")
	}
	cases, err := ro.ListCases(false)
	if err != nil {
		t.Fatalf("ro list: %v", err)
	}
	if len(cases) != 1 {
		t.Fatalf("ro list = %+v", cases)
	}

	writes := map[string]func() error{
		"CreateCase":  func() error { _, err := ro.CreateCase("x", ""); return err },
		"UpdateCase":  func() error { _, err := ro.UpdateCase(1, CaseUpdate{Title: strptr("y")}); return err },
		"DeleteCase":  func() error { return ro.DeleteCase(1) },
		"CreateNote":  func() error { _, err := ro.CreateNote(1, "a", "b"); return err },
		"UpdateNote":  func() error { _, err := ro.UpdateNote(1, "b"); return err },
		"DeleteNote":  func() error { return ro.DeleteNote(1) },
		"AppendAudit": func() error { return ro.AppendAudit("x", "y", nil) },
	}
	for name, fn := range writes {
		if err := fn(); !errors.Is(err, ErrReadOnly) {
			t.Errorf("%s in read-only mode: err = %v, want ErrReadOnly", name, err)
		}
	}

	// Library-level enforcement: even a direct Exec write fails (code 8),
	// proving the guard is not the only line of defence.
	if err := ro.DB().Exec("INSERT INTO cases (title, status, opened_at, created_at, updated_at) VALUES ('x','open','t','t','t')"); err == nil {
		t.Fatal("read-only handle accepted a write")
	}
}

func TestStoreReadOnlyRejectsPendingMigrations(t *testing.T) {
	// An empty database file has no schema: read-only open must fail closed.
	path := filepath.Join(t.TempDir(), "empty.db")
	if err := touch(path); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(Options{Path: path, ReadOnly: true}); err == nil {
		t.Fatal("read-only open of unmigrated db must fail")
	}
}

func TestStoreOpenMigratesAndQuickChecks(t *testing.T) {
	s := openRW(t)
	applied, err := AppliedVersions(s.DB())
	if err != nil {
		t.Fatal(err)
	}
	if len(applied) != 4 {
		t.Fatalf("applied = %+v", applied)
	}
	// quick_check ok is implicit in Open succeeding; assert directly too.
	if err := s.quickCheck(); err != nil {
		t.Fatalf("quick_check: %v", err)
	}
}

func TestAuditLogAppendOnlyStatic(t *testing.T) {
	// The audit log is append-only by contract (plan D-5). No production
	// source may contain an UPDATE or DELETE against audit_log. Test files
	// are excluded: they legitimately mention the strings in assertions.
	root := filepath.Clean(filepath.Join(".", "..", ".."))
	bad := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case "fixtures", "build", ".git", "dist":
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		data, err := readFile(path)
		if err != nil {
			return err
		}
		// Normalize whitespace runs so statements split across newlines
		// or with irregular spacing are still caught (review finding 2).
		upper := strings.ToUpper(strings.Join(strings.Fields(data), " "))
		for _, needle := range []string{"UPDATE AUDIT_LOG", "DELETE FROM AUDIT_LOG"} {
			if strings.Contains(upper, needle) {
				t.Errorf("%s contains %q — audit_log must be append-only", path, needle)
				bad++
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	if bad > 0 {
		t.Fatalf("%d files violate audit append-only", bad)
	}
}

func strptr(s string) *string { return &s }

func TestStoreDBFileMode0600(t *testing.T) {
	// Plan D-6: the database file must be private to its owner.
	path := filepath.Join(t.TempDir(), "mode.db")
	s, err := Open(Options{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := fi.Mode().Perm(); mode != 0600 {
		t.Fatalf("db file mode = %o, want 0600", mode)
	}
}

func TestCreateCasePersistsSummary(t *testing.T) {
	s := openRW(t)
	c, err := s.CreateCase("t1", "my summary")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if c.Summary != "my summary" {
		t.Fatalf("returned summary = %q, want %q", c.Summary, "my summary")
	}
	got, err := s.GetCase(c.ID, false)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.Summary != "my summary" {
		t.Fatalf("persisted summary = %q, want %q", got.Summary, "my summary")
	}
}

// TestLoadEventsConcurrentDedupe is the C04 M2 regression (Oracle review):
// concurrent LoadEvents calls sharing content hashes must serialize at the
// store level. The sqlite wrapper mutex guards single statements only;
// Transaction does not hold it across fn. Without the store-level writeMu two
// concurrent imports interleave on one connection: the second piggybacks the
// first transaction via the inTx flag, a UNIQUE violation can roll back BOTH
// batches, and LastInsertRowID can read another goroutine rowid, mis-linking
// entities.
func TestLoadEventsConcurrentDedupe(t *testing.T) {
	s := openRW(t)
	batchID, err := s.BeginBatch("csv", "/synthetic/fixture.csv", "sha256synthetic", 1024)
	if err != nil {
		t.Fatalf("begin batch: %v", err)
	}
	const total = 40
	evs := make([]Event, total)
	for i := range evs {
		evs[i] = Event{
			OccurredAt:    "2026-12-14T12:04:05.000000000Z",
			TimePrecision: "exact",
			Kind:          "synthetic",
			Actor:         "analyst",
			Action:        "test",
			RawText:       fmt.Sprintf("synthetic event %d", i),
			SourceLocator: fmt.Sprintf("line:%d", i),
			ContentHash:   fmt.Sprintf("hash-%04d", i),
		}
	}
	const workers = 4
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			_, err := s.LoadEvents(batchID, "sha256synthetic", evs, nil)
			errs[w] = err
		}(w)
	}
	wg.Wait()
	for w, err := range errs {
		if err != nil {
			t.Fatalf("worker %d: LoadEvents: %v", w, err)
		}
	}
	var n int64
	r, err := s.db.Query("SELECT COUNT(*) FROM events")
	if err != nil {
		t.Fatalf("count events: %v", err)
	}
	if r.Next() {
		if err := r.Scan(&n); err != nil {
			t.Fatalf("scan count: %v", err)
		}
	}
	r.Close()
	if err := r.Err(); err != nil {
		t.Fatalf("rows err: %v", err)
	}
	if n != total {
		t.Errorf("events = %d, want %d", n, total)
	}
	rows, err := s.db.Query("SELECT status, COUNT(*) FROM import_records GROUP BY status")
	if err != nil {
		t.Fatalf("query records: %v", err)
	}
	got := map[string]int64{}
	for rows.Next() {
		var st string
		var c int64
		if err := rows.Scan(&st, &c); err != nil {
			t.Fatalf("scan records: %v", err)
		}
		got[st] = c
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Fatalf("records rows err: %v", err)
	}
	if got[RecordOK] != total {
		t.Errorf("ok records = %d, want %d", got[RecordOK], total)
	}
	if got[RecordSkippedDup] != (workers-1)*total {
		t.Errorf("skipped-dup records = %d, want %d", got[RecordSkippedDup], (workers-1)*total)
	}
}

// TestQueryEntityIDNilTx is the C04 review-fix regression: queryEntityID
// documents a nil-tx fallback to the store's own connection, but its
// id-resolving SELECT used the raw tx parameter (nil dereference on the
// documented nil path). White-box test pins the contract: nil tx resolves
// against s.db, and repeated upserts widen first/last seen via MIN/MAX.
func TestQueryEntityIDNilTx(t *testing.T) {
	s := openRW(t)
	ref := EntityRef{Type: "ip", Name: "10.9.8.7", Role: "mentioned"}
	hash := EntityHash(ref)
	id, err := s.queryEntityID(nil, nil, ref, hash, "2026-12-14T12:04:05.000000000Z")
	if err != nil {
		t.Fatalf("queryEntityID with nil tx: %v", err)
	}
	if id <= 0 {
		t.Fatalf("entity id = %d, want > 0", id)
	}
	id2, err := s.queryEntityID(nil, nil, ref, hash, "2026-12-14T13:04:05.000000000Z")
	if err != nil {
		t.Fatalf("second queryEntityID: %v", err)
	}
	if id2 != id {
		t.Fatalf("second call id = %d, want same row %d", id2, id)
	}
	r, err := s.db.Query(`SELECT first_seen, last_seen FROM entities WHERE id = ?`, id)
	if err != nil {
		t.Fatalf("query entity: %v", err)
	}
	var first, last string
	if r.Next() {
		if err := r.Scan(&first, &last); err != nil {
			t.Fatalf("scan entity: %v", err)
		}
	}
	r.Close()
	if err := r.Err(); err != nil {
		t.Fatalf("rows err: %v", err)
	}
	if first != "2026-12-14T12:04:05.000000000Z" || last != "2026-12-14T13:04:05.000000000Z" {
		t.Fatalf("first_seen/last_seen = %q/%q, want 12:04/13:04 widened", first, last)
	}
}
