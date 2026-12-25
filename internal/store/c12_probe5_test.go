package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"chronicle/internal/sqlite"
)

func TestC12Probe5CorruptErrors(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "p5.db")
	seed, err := Open(Options{Path: path, Actor: "s", Now: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := seed.CreateCase("c", "sum"); err != nil {
		t.Fatal(err)
	}
	seed.Close()
	for _, s := range []string{"-wal", "-shm"} {
		_ = os.Remove(path + s)
	}
	// collect user-table rootpages from a healthy read-only open
	ho, err := sqlite.Open(path, sqlite.Opts{ReadOnly: true})
	if err != nil {
		t.Fatalf("healthy ro open: %v", err)
	}
	rows, err := ho.Query("SELECT rootpage FROM sqlite_master WHERE type in ('table','index') AND rootpage > 1")
	if err != nil {
		t.Fatalf("rootpage query: %v", err)
	}
	var pages []int64
	for rows.Next() {
		var rp int64
		if err := rows.Scan(&rp); err != nil {
			t.Fatal(err)
		}
		pages = append(pages, rp)
	}
	rows.Close()
	ho.Close()
	t.Logf("user rootpages: %v", pages)
	// corrupt only those pages
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	const ps = 4096
	for _, rp := range pages {
		off := (rp - 1) * ps
		if int(off)+ps <= len(data) {
			for i := off; i < off+ps; i++ {
				data[i] = 'X'
			}
		}
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	rodb, err := sqlite.Open(path, sqlite.Opts{ReadOnly: true})
	if err != nil {
		t.Fatalf("corrupt ro open: %v", err)
	}
	qrows, err := rodb.Query("SELECT count(*) FROM cases")
	t.Logf("count(*) prepare err: %v", err)
	if err == nil {
		for qrows.Next() {
		}
		t.Logf("count(*) step err (rows.Err): %v", qrows.Err())
		qrows.Close()
	}
	rodb.Close()
}
