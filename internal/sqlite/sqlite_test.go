package sqlite

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func tempDB(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "test.db")
}

func openRW(t *testing.T) *DB {
	t.Helper()
	db, err := Open(tempDB(t), Opts{})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestVersion(t *testing.T) {
	v := Version()
	if !strings.HasPrefix(v, "3.") {
		t.Fatalf("sqlite3_libversion() = %q, want 3.x", v)
	}
	t.Logf("linked libsqlite3 %s", v)
}

func TestExecQueryRoundTrip(t *testing.T) {
	db := openRW(t)
	if err := db.Exec("CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT NOT NULL, score REAL, note TEXT)"); err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := db.Exec("INSERT INTO t (name, score, note) VALUES (?, ?, ?)", "alpha", 1.5, nil); err != nil {
		t.Fatalf("insert: %v", err)
	}
	id, err := db.LastInsertRowID()
	if err != nil || id != 1 {
		t.Fatalf("LastInsertRowID = %d, %v; want 1", id, err)
	}
	n, err := db.Changes()
	if err != nil || n != 1 {
		t.Fatalf("Changes = %d, %v; want 1", n, err)
	}
	if err := db.Exec("INSERT INTO t (name, score) VALUES (?, ?)", "beta", 2.5); err != nil {
		t.Fatalf("insert2: %v", err)
	}
	rows, err := db.Query("SELECT id, name, score, note FROM t ORDER BY id")
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	defer rows.Close()
	got := []string{"alpha", "beta"}
	i := 0
	for rows.Next() {
		var (
			id    int64
			name  string
			score float64
			note  string
		)
		if err := rows.Scan(&id, &name, &score, &note); err != nil {
			t.Fatalf("scan: %v", err)
		}
		if id != int64(i+1) || name != got[i] || score != float64(i+1)+0.5 || note != "" {
			t.Fatalf("row %d = (%d,%q,%v,%q)", i, id, name, score, note)
		}
		i++
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows err: %v", err)
	}
	if i != 2 {
		t.Fatalf("got %d rows, want 2", i)
	}
}

func TestScanAnyAndParams(t *testing.T) {
	db := openRW(t)
	if err := db.Exec("CREATE TABLE t (a, b, c, d)"); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("INSERT INTO t VALUES (?, ?, ?, ?)", int64(7), 1.25, "text", nil); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("INSERT INTO t VALUES (?, ?, ?, ?)", true, 0.0, "", "x"); err != nil {
		t.Fatal(err)
	}
	rows, err := db.Query("SELECT a, b, c, d FROM t ORDER BY rowid")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var first []any
	for rows.Next() {
		var a, b, c, d any
		if err := rows.Scan(&a, &b, &c, &d); err != nil {
			t.Fatal(err)
		}
		first = []any{a, b, c, d}
		break
	}
	want := []any{int64(7), 1.25, "text", nil}
	for i := range want {
		if first[i] != want[i] {
			t.Fatalf("col %d = %#v, want %#v", i, first[i], want[i])
		}
	}
	// bool binds as integer 1
	rows2, err := db.Query("SELECT a FROM t WHERE rowid = 2")
	if err != nil {
		t.Fatal(err)
	}
	defer rows2.Close()
	if rows2.Next() {
		var v int64
		if err := rows2.Scan(&v); err != nil {
			t.Fatal(err)
		}
		if v != 1 {
			t.Fatalf("bool bind = %d, want 1", v)
		}
	}
}

func TestParamCountMismatch(t *testing.T) {
	db := openRW(t)
	if err := db.Exec("CREATE TABLE t (x)"); err != nil {
		t.Fatal(err)
	}
	err := db.Exec("INSERT INTO t VALUES (?)", 1, 2)
	if err == nil || !strings.Contains(err.Error(), "expects 1 parameters") {
		t.Fatalf("err = %v, want parameter count error", err)
	}
}

func TestReadOnlyEnforcement(t *testing.T) {
	path := tempDB(t)
	rw, err := Open(path, Opts{})
	if err != nil {
		t.Fatal(err)
	}
	if err := rw.Exec("CREATE TABLE t (x)"); err != nil {
		t.Fatal(err)
	}
	if err := rw.Exec("INSERT INTO t VALUES (1)"); err != nil {
		t.Fatal(err)
	}
	if err := rw.Close(); err != nil {
		t.Fatal(err)
	}
	ro, err := Open(path, Opts{ReadOnly: true})
	if err != nil {
		t.Fatalf("open ro: %v", err)
	}
	defer ro.Close()
	if !ro.ReadOnly() {
		t.Fatal("ReadOnly() = false")
	}
	// Reads work.
	rows, err := ro.Query("SELECT x FROM t")
	if err != nil {
		t.Fatalf("read on ro: %v", err)
	}
	if !rows.Next() {
		t.Fatalf("expected one row: %v", rows.Err())
	}
	rows.Close()
	// Writes fail with SQLITE_READONLY at the library level.
	err = ro.Exec("INSERT INTO t VALUES (2)")
	if !IsReadOnly(err) {
		t.Fatalf("write on ro: err = %v, want SQLITE_READONLY", err)
	}
	var e *Error
	if errors.As(err, &e) && e.Code != 8 {
		t.Fatalf("code = %d, want 8", e.Code)
	}
}

func TestForeignKeyPragmas(t *testing.T) {
	db := openRW(t)
	if err := db.Exec("CREATE TABLE p (id INTEGER PRIMARY KEY)"); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("CREATE TABLE c (p_id INTEGER NOT NULL REFERENCES p(id))"); err != nil {
		t.Fatal(err)
	}
	err := db.Exec("INSERT INTO c VALUES (99)")
	if err == nil {
		t.Fatal("FK violation not rejected")
	}
	if err := db.Exec("INSERT INTO p VALUES (1)"); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("INSERT INTO c VALUES (1)"); err != nil {
		t.Fatalf("valid FK insert failed: %v", err)
	}
}

func TestTransactionCommitRollback(t *testing.T) {
	db := openRW(t)
	if err := db.Exec("CREATE TABLE t (x)"); err != nil {
		t.Fatal(err)
	}
	boom := errors.New("boom")
	err := db.Transaction(func(tx *DB) error {
		if err := tx.Exec("INSERT INTO t VALUES (1)"); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("Transaction err = %v, want boom", err)
	}
	rows, err := db.Query("SELECT COUNT(*) FROM t")
	if err != nil {
		t.Fatal(err)
	}
	if !rows.Next() {
		t.Fatal(rows.Err())
	}
	var n int64
	if err := rows.Scan(&n); err != nil {
		t.Fatal(err)
	}
	rows.Close()
	if n != 0 {
		t.Fatalf("rollback failed: count = %d", n)
	}
	if err := db.Transaction(func(tx *DB) error {
		return tx.Exec("INSERT INTO t VALUES (2)")
	}); err != nil {
		t.Fatalf("commit tx: %v", err)
	}
	rows2, err := db.Query("SELECT COUNT(*) FROM t")
	if err != nil {
		t.Fatal(err)
	}
	if !rows2.Next() {
		t.Fatal(rows2.Err())
	}
	var n2 int64
	if err := rows2.Scan(&n2); err != nil {
		t.Fatal(err)
	}
	rows2.Close()
	if n2 != 1 {
		t.Fatalf("commit failed: count = %d", n2)
	}
}

func TestClosedConnectionErrors(t *testing.T) {
	db, err := Open(tempDB(t), Opts{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil { // idempotent
		t.Fatal(err)
	}
	if err := db.Exec("CREATE TABLE t (x)"); err == nil {
		t.Fatal("exec on closed conn should fail")
	}
	if _, err := db.Query("SELECT 1"); err == nil {
		t.Fatal("query on closed conn should fail")
	}
}

func TestNulStringRejected(t *testing.T) {
	db := openRW(t)
	if err := db.Exec("CREATE TABLE t (x)"); err != nil {
		t.Fatal(err)
	}
	err := db.Exec("INSERT INTO t VALUES (?)", "bad\x00string")
	if err == nil || !strings.Contains(err.Error(), "NUL") {
		t.Fatalf("err = %v, want NUL rejection", err)
	}
}

func TestScanUnsupportedDest(t *testing.T) {
	db := openRW(t)
	if err := db.Exec("CREATE TABLE t (x)"); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("INSERT INTO t VALUES (1)"); err != nil {
		t.Fatal(err)
	}
	rows, err := db.Query("SELECT x FROM t")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	if rows.Next() {
		var n uint16
		err := rows.Scan(&n)
		if err == nil || !strings.Contains(err.Error(), "unsupported scan destination") {
			t.Fatalf("err = %v, want unsupported destination", err)
		}
	}
}

func TestMultiStatementExec(t *testing.T) {
	db := openRW(t)
	sql := "CREATE TABLE a (x); CREATE TABLE b (y); INSERT INTO a VALUES (1); INSERT INTO b VALUES (2);"
	if err := db.Exec(sql); err != nil {
		t.Fatalf("multi-stmt exec: %v", err)
	}
	for _, q := range []string{"SELECT COUNT(*) FROM a", "SELECT COUNT(*) FROM b"} {
		rows, err := db.Query(q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		if !rows.Next() {
			t.Fatalf("%s: no rows: %v", q, rows.Err())
		}
		var n int64
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		rows.Close()
		if n != 1 {
			t.Fatalf("%s: count = %d, want 1", q, n)
		}
	}
	// Semicolon-only / empty SQL is a no-op, not an error.
	if err := db.Exec("  ;  ; "); err != nil {
		t.Fatalf("empty exec: %v", err)
	}
	// A syntax error anywhere fails the whole call.
	if err := db.Exec("CREATE TABLE ok (x); SELECT ;"); err == nil {
		t.Fatal("expected syntax error")
	}
}

func TestNestedTransactionFailureMarksDirty(t *testing.T) {
	db := openRW(t)
	if err := db.Exec("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)"); err != nil {
		t.Fatalf("create: %v", err)
	}
	// The outer fn deliberately ignores the nested error; the dirty flag
	// must still refuse the COMMIT (review finding 5).
	outerErr := db.Transaction(func(tx *DB) error {
		_ = tx.Transaction(func(tx2 *DB) error {
			if err := tx2.Exec("INSERT INTO t (v) VALUES ('x')"); err != nil {
				return err
			}
			return errors.New("nested failure")
		})
		return nil
	})
	if outerErr == nil {
		t.Fatal("outer Transaction committed despite nested error")
	}
	rows, err := db.Query("SELECT COUNT(*) FROM t")
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	var n int64
	for rows.Next() {
		if err := rows.Scan(&n); err != nil {
			t.Fatalf("scan: %v", err)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows: %v", err)
	}
	if err := rows.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if n != 0 {
		t.Fatalf("rows committed after dirty tx: %d", n)
	}
}
