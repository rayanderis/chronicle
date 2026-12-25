package store

// C12 preservation milestone tests (plan §14 C12 row).
//
// TestC12StepwiseRealMigrationsUpgrade proves every numbered embedded
// migration applies stepwise to a previous-version database and the
// upgraded schema is identical to a full-set-from-empty reference.
//
// TestC12TombstoneKeepsEvidenceOriginal proves tombstoning a timeline
// event never touches the preserved evidence original on disk.

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"chronicle/internal/sqlite"
)

// c12PrefixFS exposes only the migration files whose full names are in keep.
type c12PrefixFS struct {
	fsys fs.FS
	keep map[string]bool
}

func (p c12PrefixFS) Open(name string) (fs.File, error) {
	if p.keep[name] {
		return p.fsys.Open(name)
	}
	return nil, fs.ErrNotExist
}

func (p c12PrefixFS) ReadDir(name string) ([]fs.DirEntry, error) {
	entries, err := fs.ReadDir(p.fsys, name)
	if err != nil {
		return nil, err
	}
	var out []fs.DirEntry
	for _, e := range entries {
		if p.keep["migrations/"+e.Name()] {
			out = append(out, e)
		}
	}
	return out, nil
}

// c12SchemaFingerprint returns the sorted sqlite_master contents.
func c12SchemaFingerprint(t *testing.T, db *sqlite.DB) string {
	t.Helper()
	rows, err := db.Query("SELECT type, name, coalesce(sql, '') FROM sqlite_master ORDER BY type, name")
	if err != nil {
		t.Fatalf("fingerprint query: %v", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var typ, name, sql string
		if err := rows.Scan(&typ, &name, &sql); err != nil {
			t.Fatalf("fingerprint scan: %v", err)
		}
		out = append(out, typ+"|"+name+"|"+sql)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("fingerprint rows: %v", err)
	}
	sort.Strings(out)
	return strings.Join(out, "\n")
}

// TestC12StepwiseRealMigrationsUpgrade applies the first k real embedded
// migrations to an empty database, then upgrades in place with the full
// embedded set. For every k the resulting schema must be identical to a
// reference database built from empty with the full set, and schema_migrations
// must record exactly one row per migration with matching checksums.
func TestC12StepwiseRealMigrationsUpgrade(t *testing.T) {
	all, err := EmbeddedMigrations()
	if err != nil {
		t.Fatalf("embedded migrations: %v", err)
	}
	if len(all) < 4 {
		t.Fatalf("expected at least 4 embedded migrations, got %d", len(all))
	}
	ref := openStoreDB(t)
	if err := ApplyMigrations(ref, all, fixedNow); err != nil {
		t.Fatalf("reference apply: %v", err)
	}
	refFP := c12SchemaFingerprint(t, ref)
	for k := 1; k < len(all); k++ {
		keep := map[string]bool{}
		for _, m := range all[:k] {
			keep["migrations/"+m.Name] = true
		}
		db := openStoreDB(t)
		part, err := LoadMigrations(c12PrefixFS{fsys: migrationFS, keep: keep})
		if err != nil {
			t.Fatalf("k=%d load: %v", k, err)
		}
		if len(part) != k {
			t.Fatalf("k=%d: loaded %d migrations, want %d", k, len(part), k)
		}
		if err := ApplyMigrations(db, part, fixedNow); err != nil {
			t.Fatalf("k=%d apply partial: %v", k, err)
		}
		if err := ApplyMigrations(db, all, fixedNow); err != nil {
			t.Fatalf("k=%d upgrade: %v", k, err)
		}
		applied, err := AppliedVersions(db)
		if err != nil {
			t.Fatalf("k=%d applied: %v", k, err)
		}
		if len(applied) != len(all) {
			t.Fatalf("k=%d: schema_migrations has %d rows, want %d", k, len(applied), len(all))
		}
		for i, av := range applied {
			if av.Version != all[i].Version {
				t.Fatalf("k=%d: applied version %d at position %d, want %d", k, av.Version, i, all[i].Version)
			}
			if av.Checksum != all[i].Checksum {
				t.Fatalf("k=%d: checksum mismatch at version %d", k, av.Version)
			}
		}
		if fp := c12SchemaFingerprint(t, db); fp != refFP {
			t.Errorf("k=%d: upgraded schema differs from full-set reference", k)
		}
	}
}

// TestC12TombstoneKeepsEvidenceOriginal proves the preservation contract:
// tombstoning a timeline event soft-deletes the event row (live reads filter
// deleted_at) but the preserved evidence original on disk is never touched
// and stays resolvable through the store (auditability, plan D-5).
func TestC12TombstoneKeepsEvidenceOriginal(t *testing.T) {
	s := openRW(t)
	c, err := s.CreateCase("C12 Tombstone Preservation", "fixture")
	if err != nil {
		t.Fatalf("create case: %v", err)
	}
	_ = c
	bid, err := s.BeginBatch("jsonl", "/synthetic/tomb.jsonl", "sha256:tombfeed", 1)
	if err != nil {
		t.Fatalf("begin batch: %v", err)
	}
	orig := filepath.Join(t.TempDir(), "original.jsonl")
	data := []byte("{\"synthetic\":true}\n")
	if err := os.WriteFile(orig, data, 0o600); err != nil {
		t.Fatalf("write original: %v", err)
	}
	sum := sha256.Sum256(data)
	if err := s.RecordEvidenceOriginal(bid, orig, int64(len(data)), fmt.Sprintf("%x", sum), "original.jsonl"); err != nil {
		t.Fatalf("record original: %v", err)
	}
	events := []Event{
		c12event("2026-01-01T00:00:00Z", "login", "alice", "login", "ok", nil),
	}
	ins, err := s.LoadEvents(bid, "sha256:tombfeed", events, nil)
	if err != nil {
		t.Fatalf("load events: %v", err)
	}
	if len(ins) != 1 || ins[0].EventID <= 0 {
		t.Fatalf("insert results: %+v", ins)
	}
	s.RebuildFTS()
	if err := s.FinishBatch(bid, BatchDone, `{"ingested":1}`); err != nil {
		t.Fatalf("finish batch: %v", err)
	}
	path, ok, err := s.OriginalPathForBatch(bid)
	if err != nil || !ok {
		t.Fatalf("OriginalPathForBatch before tombstone: %v ok=%v", err, ok)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read original before tombstone: %v", err)
	}
	if !bytes.Equal(before, data) {
		t.Fatalf("original bytes mismatch before tombstone")
	}
	if err := s.TombstoneEvent(ins[0].EventID); err != nil {
		t.Fatalf("tombstone: %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read original after tombstone: %v", err)
	}
	if !bytes.Equal(before, after) || !bytes.Equal(after, data) {
		t.Fatalf("original bytes changed after tombstone")
	}
	path2, ok2, err2 := s.OriginalPathForBatch(bid)
	if err2 != nil || !ok2 || path2 != path {
		t.Fatalf("OriginalPathForBatch after tombstone: %v ok=%v path=%q", err2, ok2, path2)
	}
	b, err := s.GetBatch(bid)
	if err != nil {
		t.Fatalf("get batch: %v", err)
	}
	if b.Status != BatchDone {
		t.Fatalf("batch status = %q, want %q", b.Status, BatchDone)
	}
}
