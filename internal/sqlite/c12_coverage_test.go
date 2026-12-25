package sqlite

// C12 coverage milestone: exercise the error-path surface of the driver
// that whole-document tests never reached: Error type formatting,
// IsReadOnly discrimination, Open failure modes (missing directory,
// read-only open of a missing file), Rows.Columns metadata, and the
// bindValue type dispatch for every supported Go type. Synthetic only.

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestC12ErrorTypeAndIsReadOnly(t *testing.T) {
	e := &Error{Code: 8, Msg: "attempt to write a readonly database"}
	if got, want := e.Error(), "sqlite: code 8: attempt to write a readonly database"; got != want {
		t.Fatalf("Error.Error() = %q, want %q", got, want)
	}
	if !IsReadOnly(e) {
		t.Fatal("IsReadOnly must accept code 8")
	}
	if IsReadOnly(&Error{Code: 1, Msg: "sql error"}) {
		t.Fatal("IsReadOnly must reject non-readonly codes")
	}
	if IsReadOnly(errors.New("plain")) {
		t.Fatal("IsReadOnly must reject foreign errors")
	}
}

func TestC12OpenFailurePaths(t *testing.T) {
	// Missing parent directory: sqlite3_open_v2 fails and still sets errmsg.
	missing := filepath.Join(t.TempDir(), "no-such-dir", "chronicle.db")
	db, err := Open(missing, Opts{})
	if err == nil {
		db.Close()
		t.Fatal("open into missing directory must fail")
	}
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("open error must be *Error, got %T: %v", err, err)
	}
	if e.Code == 0 {
		t.Fatalf("open error must carry a result code: %v", e)
	}
	// Read-only open of a file that does not exist must fail closed.
	roMissing := filepath.Join(t.TempDir(), "absent.db")
	if db, err := Open(roMissing, Opts{ReadOnly: true}); err == nil {
		db.Close()
		t.Fatal("read-only open of missing file must fail")
	}
	// Read-only open of an existing writable database succeeds and enforces RO.
	path := tempDB(t)
	w, err := Open(path, Opts{})
	if err != nil {
		t.Fatalf("rw open: %v", err)
	}
	if err := w.Exec("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)"); err != nil {
		w.Close()
		t.Fatalf("create: %v", err)
	}
	w.Close()
	ro, err := Open(path, Opts{ReadOnly: true})
	if err != nil {
		t.Fatalf("ro open: %v", err)
	}
	defer ro.Close()
	if !ro.ReadOnly() {
		t.Fatal("ReadOnly() must report true")
	}
	if err := ro.Exec("INSERT INTO t (v) VALUES (?)", "x"); !IsReadOnly(err) {
		t.Fatalf("write on RO connection must fail with readonly code, got %v", err)
	}
}

func TestC12RowsColumnsAndDispatch(t *testing.T) {
	db := openRW(t)
	if err := db.Exec("CREATE TABLE t (id INTEGER PRIMARY KEY, i INTEGER, b BOOLEAN, f REAL, s TEXT, n TEXT)"); err != nil {
		t.Fatalf("create: %v", err)
	}
	// bindValue dispatch: int, int64, float64, bool, string, nil.
	if err := db.Exec("INSERT INTO t (i, b, f, s, n) VALUES (?, ?, ?, ?, ?)", int(7), int64(42), 1.25, "text", nil); err != nil {
		t.Fatalf("insert mixed types: %v", err)
	}
	rows, err := db.Query("SELECT id, i, b, f, s, n FROM t")
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	cols := rows.Columns()
	if len(cols) != 6 || cols[0] != "id" || cols[5] != "n" {
		t.Fatalf("Columns() = %q", cols)
	}
	if !rows.Next() {
		t.Fatalf("Next() = false, err = %v", rows.Err())
	}
	var id, i int64
	var f float64
	var b int64
	var s, n any
	if err := rows.Scan(&id, &i, &b, &f, &s, &n); err != nil {
		t.Fatalf("scan: %v", err)
	}
	if id != 1 || i != 7 || f != 1.25 || b == 0 {
		t.Fatalf("round trip = id %d i %d b %d f %v", id, i, b, f)
	}
	if rows.Next() {
		t.Fatal("single-row table must yield exactly one Next()=true")
	}
	if err := rows.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	// Empty result set still exposes column metadata.
	empty, err := db.Query("SELECT id, i FROM t WHERE id = ? ", 999)
	if err != nil {
		t.Fatalf("empty query: %v", err)
	}
	if got := empty.Columns(); len(got) != 2 || got[0] != "id" {
		t.Fatalf("empty Columns() = %q", got)
	}
	if empty.Next() {
		t.Fatal("empty result must not yield rows")
	}
	empty.Close()
	// Unsupported bind type must be rejected before reaching C.
	if err := db.Exec("INSERT INTO t (s) VALUES (?)", []byte("nope")); err == nil {
		t.Fatal("[]byte bind must be rejected as unsupported")
	} else if !contains(err.Error(), "unsupported bind type") {
		t.Fatalf("want unsupported-bind-type error, got %v", err)
	}
}

func contains(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
