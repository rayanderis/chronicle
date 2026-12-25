package sqlite

/*
#include <stdlib.h>
typedef struct sqlite3 sqlite3;
typedef struct sqlite3_stmt sqlite3_stmt;
int sqlite3_prepare_v2(sqlite3 *db, const char *zSql, int nByte, sqlite3_stmt **ppStmt, const char **pzTail);
int sqlite3_finalize(sqlite3_stmt *pStmt);
*/
import "C"

import "unsafe"

// bindOutOfRange prepares a one-parameter statement and binds v at index 99,
// which the C layer rejects with SQLITE_RANGE (25). It is a test seam so
// in-package tests can exercise bindValue rc!=0 guards and rcErr; the go
// tool forbids cgo inside _test.go files, so the declarations live here.
// No production code path calls it.
func bindOutOfRange(db *DB, v any) error {
	s := C.CString("SELECT ?")
	defer C.free(unsafe.Pointer(s))
	var stmt *C.sqlite3_stmt
	if rc := C.sqlite3_prepare_v2(db.h, s, C.int(-1), &stmt, nil); rc != 0 {
		return rcErr(rc)
	}
	defer C.sqlite3_finalize(stmt)
	return bindValue(stmt, C.int(99), v)
}
