package store

import (
	"crypto/sha256"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"chronicle/internal/sqlite"
)

func fixedNow() time.Time {
	return time.Date(2026, 12, 18, 4, 0, 0, 0, time.UTC)
}

func openStoreDB(t *testing.T) *sqlite.DB {
	t.Helper()
	db, err := sqlite.Open(filepath.Join(t.TempDir(), "store.db"), sqlite.Opts{})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestEmbeddedMigrationsLoad(t *testing.T) {
	migs, err := EmbeddedMigrations()
	if err != nil {
		t.Fatalf("embedded: %v", err)
	}
	if len(migs) == 0 {
		t.Fatal("no embedded migrations")
	}
	for i, m := range migs {
		if m.Version != i+1 {
			t.Fatalf("migration %d has version %d; want dense 1..N", i, m.Version)
		}
		want := fmt.Sprintf("%x", sha256.Sum256([]byte(m.SQL)))
		if m.Checksum != want {
			t.Fatalf("migration %d checksum mismatch", m.Version)
		}
	}
	t.Logf("embedded migrations: %d (v%d..v%d)", len(migs), migs[0].Version, migs[len(migs)-1].Version)
}

func TestApplyMigrationsCreatesFullSchema(t *testing.T) {
	db := openStoreDB(t)
	migs, err := EmbeddedMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if err := ApplyMigrations(db, migs, fixedNow); err != nil {
		t.Fatalf("apply: %v", err)
	}
	// Every contract table + the FTS virtual table must exist.
	want := []string{
		"cases", "notes", "note_history", "events", "events_fts",
		"entities", "event_entities", "findings", "correlations",
		"bookmarks", "import_batches", "import_records", "audit_log",
		"settings", "schema_migrations", "evidence_originals",
	}
	for _, name := range want {
		rows, err := db.Query("SELECT name FROM sqlite_master WHERE type IN ('table','view') AND name = ?", name)
		if err != nil {
			t.Fatal(err)
		}
		if !rows.Next() {
			t.Errorf("table %q missing after migrations", name)
		}
		rows.Close()
	}
	// schema_migrations records exactly one row for the embedded set.
	applied, err := AppliedVersions(db)
	if err != nil {
		t.Fatal(err)
	}
	if len(applied) != len(migs) {
		t.Fatalf("schema_migrations has %d rows, want %d", len(applied), len(migs))
	}
	if applied[0].AppliedAt != fixedNow().Format(time.RFC3339) {
		t.Fatalf("applied_at = %q, want %q", applied[0].AppliedAt, fixedNow().Format(time.RFC3339))
	}
	// Idempotent: applying again is a no-op.
	if err := ApplyMigrations(db, migs, fixedNow); err != nil {
		t.Fatalf("second apply: %v", err)
	}
	applied2, err := AppliedVersions(db)
	if err != nil {
		t.Fatal(err)
	}
	if len(applied2) != len(migs) {
		t.Fatalf("second apply changed schema_migrations: %d rows", len(applied2))
	}
}

func TestApplyMigrationsChecksumMismatchFailsClosed(t *testing.T) {
	db := openStoreDB(t)
	migs, err := EmbeddedMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if err := ApplyMigrations(db, migs, fixedNow); err != nil {
		t.Fatal(err)
	}
	// Tamper: same version, different content.
	tampered := append([]Migration(nil), migs...)
	tampered[0] = Migration{
		Version:  migs[0].Version,
		Name:     migs[0].Name,
		SQL:      migs[0].SQL + "\n-- tampered\n",
		Checksum: "0000000000000000000000000000000000000000000000000000000000000000",
	}
	err = ApplyMigrations(db, tampered, fixedNow)
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("err = %v, want checksum mismatch", err)
	}
}

func TestApplyMigrationsBadMigrationRollsBackItsTransaction(t *testing.T) {
	db := openStoreDB(t)
	fsys := fstest.MapFS{
		"migrations/0001_good.sql": &fstest.MapFile{Data: []byte(
			"CREATE TABLE IF NOT EXISTS good_t (x);")},
		"migrations/0002_bad.sql": &fstest.MapFile{Data: []byte(
			"CREATE TABLE IF NOT EXISTS bad_t (x); THIS IS NOT SQL;")},
	}
	migs, err := LoadMigrations(fsys)
	if err != nil {
		t.Fatal(err)
	}
	err = ApplyMigrations(db, migs, fixedNow)
	if err == nil {
		t.Fatal("expected failure from bad migration")
	}
	// Fail-closed: startup aborts; the bad migration is NOT recorded, and
	// its partial DDL is rolled back.
	applied, err := AppliedVersions(db)
	if err != nil {
		t.Fatal(err)
	}
	if len(applied) != 1 || applied[0].Version != 1 {
		t.Fatalf("schema_migrations = %+v, want only version 1", applied)
	}
	rows, err := db.Query("SELECT name FROM sqlite_master WHERE name = 'bad_t'")
	if err != nil {
		t.Fatal(err)
	}
	if rows.Next() {
		t.Fatal("bad_t survived rollback")
	}
	rows.Close()
	// The good migration is recorded and its table exists.
	rows2, err := db.Query("SELECT name FROM sqlite_master WHERE name = 'good_t'")
	if err != nil {
		t.Fatal(err)
	}
	if !rows2.Next() {
		t.Fatal("good_t missing")
	}
	rows2.Close()
}

func TestLoadMigrationsValidation(t *testing.T) {
	// Duplicate version prefix.
	dup := fstest.MapFS{
		"migrations/0001_a.sql": &fstest.MapFile{Data: []byte("SELECT 1")},
		"migrations/0001_b.sql": &fstest.MapFile{Data: []byte("SELECT 1")},
	}
	if _, err := LoadMigrations(dup); err == nil || !strings.Contains(err.Error(), "duplicate version") {
		t.Fatalf("dup err = %v", err)
	}
	// Bad version prefix.
	bad := fstest.MapFS{
		"migrations/notanumber_x.sql": &fstest.MapFile{Data: []byte("SELECT 1")},
	}
	if _, err := LoadMigrations(bad); err == nil || !strings.Contains(err.Error(), "bad version prefix") {
		t.Fatalf("bad prefix err = %v", err)
	}
	// Missing directory.
	empty := fstest.MapFS{}
	if _, err := LoadMigrations(empty); err == nil {
		t.Fatal("expected error for missing migrations dir")
	}
	// Non-.sql files are ignored.
	mixed := fstest.MapFS{
		"migrations/0001_a.sql": &fstest.MapFile{Data: []byte("SELECT 1")},
		"migrations/README.txt": &fstest.MapFile{Data: []byte("ignore me")},
	}
	migs, err := LoadMigrations(mixed)
	if err != nil {
		t.Fatal(err)
	}
	if len(migs) != 1 {
		t.Fatalf("got %d migrations, want 1", len(migs))
	}
}

func TestApplyMigrationsFromPreviousVersion(t *testing.T) {
	// Acceptance: migrations apply idempotently from empty AND from a
	// previous version (in-place upgrade path, plan D-4).
	db := openStoreDB(t)
	defer db.Close()

	sqlA := "CREATE TABLE alpha (id INTEGER PRIMARY KEY, note TEXT)"
	sqlB := "CREATE TABLE beta (id INTEGER PRIMARY KEY)"
	sqlC := "CREATE TABLE gamma (id INTEGER PRIMARY KEY)"
	fsA := fstest.MapFS{
		"migrations/0001_alpha.sql": &fstest.MapFile{Data: []byte(sqlA)},
		"migrations/0002_beta.sql":  &fstest.MapFile{Data: []byte(sqlB)},
	}
	fsB := fstest.MapFS{
		"migrations/0001_alpha.sql": &fstest.MapFile{Data: []byte(sqlA)},
		"migrations/0002_beta.sql":  &fstest.MapFile{Data: []byte(sqlB)},
		"migrations/0003_gamma.sql": &fstest.MapFile{Data: []byte(sqlC)},
	}

	setA, err := LoadMigrations(fsA)
	if err != nil {
		t.Fatal(err)
	}
	if err := ApplyMigrations(db, setA, fixedNow); err != nil {
		t.Fatalf("apply set A: %v", err)
	}

	// Upgrade in place: same database file, one new migration.
	setB, err := LoadMigrations(fsB)
	if err != nil {
		t.Fatal(err)
	}
	if err := ApplyMigrations(db, setB, fixedNow); err != nil {
		t.Fatalf("apply set B: %v", err)
	}

	applied, err := AppliedVersions(db)
	if err != nil {
		t.Fatal(err)
	}
	if len(applied) != 3 {
		t.Fatalf("applied versions = %+v, want 3", applied)
	}
	if applied[2].Version != 3 {
		t.Fatalf("last applied = %+v, want version 3", applied[2])
	}

	// Idempotent re-apply changes nothing.
	if err := ApplyMigrations(db, setB, fixedNow); err != nil {
		t.Fatalf("re-apply: %v", err)
	}
	applied2, err := AppliedVersions(db)
	if err != nil {
		t.Fatal(err)
	}
	if len(applied2) != 3 {
		t.Fatalf("re-apply changed schema_migrations: %+v", applied2)
	}

	// The newly added table is live and writable.
	if err := db.Exec("INSERT INTO gamma (id) VALUES (1)"); err != nil {
		t.Fatalf("insert into gamma: %v", err)
	}
}
