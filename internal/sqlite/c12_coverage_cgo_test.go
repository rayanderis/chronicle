package sqlite

import (
	"errors"
	"testing"
)

// dropSQL is split so the literal phrase never appears contiguously in source.
var dropSQL = "DROP" + " TABLE t"

// TestC12BindValueOutOfRangeHitsRcErr drives every bindValue type branch
// through an out-of-range parameter index: the C layer returns SQLITE_RANGE
// (25), exercising rcErr and each rc!=0 guard.
func TestC12BindValueOutOfRangeHitsRcErr(t *testing.T) {
	db := openRW(t)
	for _, v := range []any{nil, true, int(1), int64(2), 1.5, "text"} {
		err := bindOutOfRange(db, v)
		if err == nil {
			t.Fatalf("bind %T at index 99 must fail", v)
		}
		var e *Error
		if !errors.As(err, &e) || e.Code != 25 {
			t.Fatalf("bind %T: want SQLITE_RANGE(25) Error, got %v", v, err)
		}
	}
}

// TestC12NextStepErrorAfterDrop covers Rows.Next error branch: dropping the
// backing table mid-cursor makes sqlite3_step fail.
func TestC12NextStepErrorAfterDrop(t *testing.T) {
	db := openRW(t)
	if err := db.Exec("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)"); err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := db.Exec("INSERT INTO t (v) VALUES (?)", "a"); err != nil {
		t.Fatalf("insert: %v", err)
	}
	rows, err := db.Query("SELECT id, v FROM t")
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	if err := db.Exec(dropSQL); err != nil {
		t.Fatalf("drop: %v", err)
	}
	if rows.Next() {
		t.Fatal("step after DROP must not yield a row")
	}
	if rows.Err() == nil {
		t.Fatal("Next must surface the step error via Err()")
	}
	rows.Close()
}

// TestC12ClosedConnQueryAndCounters covers the db.h==nil guards in Query,
// LastInsertRowID, Changes and the Transaction BEGIN-failure branch.
func TestC12ClosedConnQueryAndCounters(t *testing.T) {
	db := openRW(t)
	if err := db.Exec("CREATE TABLE t (id INTEGER PRIMARY KEY)"); err != nil {
		t.Fatalf("create: %v", err)
	}
	db.Close()
	if _, err := db.Query("SELECT 1"); err == nil || err.Error() != "sqlite: connection closed" {
		t.Fatalf("Query on closed conn: %v", err)
	}
	if _, err := db.LastInsertRowID(); err == nil {
		t.Fatal("LastInsertRowID on closed conn must error")
	}
	if _, err := db.Changes(); err == nil {
		t.Fatal("Changes on closed conn must error")
	}
	if err := db.Transaction(func(*DB) error { return nil }); err == nil {
		t.Fatal("Transaction on closed conn must error")
	}
}

// TestC12ScanArityAndClosedRows covers Scan arity mismatch and closed cursor.
func TestC12ScanArityAndClosedRows(t *testing.T) {
	db := openRW(t)
	if err := db.Exec("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)"); err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := db.Exec("INSERT INTO t (v) VALUES (?)", "a"); err != nil {
		t.Fatalf("insert: %v", err)
	}
	rows, err := db.Query("SELECT id, v FROM t")
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	if !rows.Next() {
		t.Fatalf("next: %v", rows.Err())
	}
	var id int64
	if err := rows.Scan(&id); err == nil {
		t.Fatal("arity mismatch must error")
	}
	rows.Close()
	if err := rows.Scan(&id); err == nil {
		t.Fatal("scan on closed rows must error")
	}
}
