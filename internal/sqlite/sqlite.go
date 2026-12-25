// Package sqlite is a minimal hand-written cgo driver for the system
// libsqlite3 (plan §3 D-1). No third-party modules, ever: only the
// C ABI functions needed by Chronicle are declared here.
//
// Linking: the box ships libsqlite3.so.0 but no unversioned .so symlink
// and no sqlite3.h, so the build relies on
//
//	#cgo LDFLAGS: -lsqlite3
//	CGO_LDFLAGS=-L<dir-containing-libsqlite3.so-symlink>
//
// (see Makefile target sqlite-link). All symbols are declared inline
// below; sqlite3.h is not required.
package sqlite

/*
#cgo LDFLAGS: -lsqlite3
#include <stdlib.h>
typedef struct sqlite3 sqlite3;
typedef struct sqlite3_stmt sqlite3_stmt;

int sqlite3_open_v2(const char *filename, sqlite3 **ppDb, int flags, const char *zVfs);
int sqlite3_close_v2(sqlite3 *db);
const char *sqlite3_errmsg(sqlite3 *db);
int sqlite3_prepare_v2(sqlite3 *db, const char *zSql, int nByte, sqlite3_stmt **ppStmt, const char **pzTail);
int sqlite3_step(sqlite3_stmt *pStmt);
int sqlite3_finalize(sqlite3_stmt *pStmt);
int sqlite3_bind_text(sqlite3_stmt *pStmt, int i, const char *s, int n, void (*destructor)(void*));
int sqlite3_bind_int64(sqlite3_stmt *pStmt, int i, long long v);
int sqlite3_bind_double(sqlite3_stmt *pStmt, int i, double v);
int sqlite3_bind_null(sqlite3_stmt *pStmt, int i);
int sqlite3_bind_parameter_count(sqlite3_stmt *pStmt);
int sqlite3_column_count(sqlite3_stmt *pStmt);
const char *sqlite3_column_name(sqlite3_stmt *pStmt, int i);
const char *sqlite3_column_text(sqlite3_stmt *pStmt, int i);
long long sqlite3_column_int64(sqlite3_stmt *pStmt, int i);
double sqlite3_column_double(sqlite3_stmt *pStmt, int i);
int sqlite3_column_type(sqlite3_stmt *pStmt, int i);
long long sqlite3_last_insert_rowid(sqlite3 *db);
int sqlite3_changes(sqlite3 *db);
const char *sqlite3_libversion(void);
int sqlite3_exec(sqlite3 *db, const char *sql, void *cb, void *data, char **errmsg);
#define SQLITE_TRANSIENT_CGO ((void (*)(void*))-1)
*/
import "C"

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"unsafe"
)

// open_v2 flags (values mirror sqlite3.h).
const (
	OpenReadOnly  = 0x00000001
	OpenReadWrite = 0x00000002
	OpenCreate    = 0x00000004
)

// SQLite primary result codes used by this driver.
const (
	codeReadonly = 8   // SQLITE_READONLY
	codeDone     = 101 // SQLITE_DONE
	codeRow      = 100 // SQLITE_ROW
)

// Column type codes.
const (
	typeInteger = 1
	typeFloat   = 2
	typeText    = 3
	typeNull    = 5
)

// Error wraps a SQLite result code with the library's message text.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return fmt.Sprintf("sqlite: code %d: %s", e.Code, e.Msg) }

// IsReadOnly reports whether err is SQLITE_READONLY (8), the code returned
// when a write is attempted on a connection opened with OPEN_READONLY.
func IsReadOnly(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Code == codeReadonly
}

// DB is a single SQLite connection. All exported methods are safe for
// concurrent use: the driver serialises access with a mutex (the underlying
// library is built THREADSAFE=1, but one-connection-one-writer keeps the
// store layer's transaction semantics simple).
type DB struct {
	h     *C.sqlite3
	mu    sync.Mutex
	ro    bool
	inTx  bool
	txErr bool // set when a nested Transaction fn returned an error
}

// Opts controls Open.
type Opts struct {
	// ReadOnly opens with SQLITE_OPEN_READONLY. Writes then fail with
	// SQLITE_READONLY (Error.Code == 8) at the library level.
	ReadOnly bool
}

// Open opens (creating if needed) the database at path and applies the
// Chronicle connection pragmas (plan §4): WAL + NORMAL synchronous for
// read/write, READONLY enforcement for read-only, foreign_keys=ON,
// busy_timeout=5000 in both modes.
func Open(path string, opts Opts) (*DB, error) {
	flags := OpenReadWrite | OpenCreate
	if opts.ReadOnly {
		flags = OpenReadOnly
	}
	pz := C.CString(path)
	defer C.free(unsafe.Pointer(pz))
	var h *C.sqlite3
	rc := C.sqlite3_open_v2(pz, &h, C.int(flags), nil)
	if rc != 0 {
		msg := "open failed"
		if h != nil {
			msg = C.GoString(C.sqlite3_errmsg(h))
			C.sqlite3_close_v2(h)
		}
		return nil, &Error{Code: int(rc), Msg: msg}
	}
	db := &DB{h: h, ro: opts.ReadOnly}
	if err := db.pragmas(); err != nil {
		C.sqlite3_close_v2(h)
		return nil, err
	}
	return db, nil
}

func (db *DB) pragmas() error {
	stmts := []string{
		"PRAGMA foreign_keys = ON",
		"PRAGMA busy_timeout = 5000",
		// C10: default 2 MiB cache forces large ORDER BY sorts (FTS broad shape, ~250K rows) into an external merge sort; 128 MiB keeps them memory-resident (run 36: broad-action p95 124.5 FAIL vs 96-98 idle-host).
		// A/B run 37: "PRAGMA cache_size = -131072" reverted — 173 ms broad-action vs 96-98 ms default (2 MiB); larger cache hurt the FTS-driven sort path.
	}
	if !db.ro {
		stmts = append([]string{"PRAGMA journal_mode = WAL", "PRAGMA synchronous = NORMAL"}, stmts...)
	}
	for _, s := range stmts {
		if err := db.Exec(s); err != nil {
			return err
		}
	}
	return nil
}

// Close releases the connection. Idempotent.
func (db *DB) Close() error {
	db.mu.Lock()
	defer db.mu.Unlock()
	if db.h == nil {
		return nil
	}
	h := db.h
	db.h = nil
	if rc := C.sqlite3_close_v2(h); rc != 0 {
		return db.errLocked(rc)
	}
	return nil
}

// ReadOnly reports whether this connection was opened read-only.
func (db *DB) ReadOnly() bool { return db.ro }

// Version returns sqlite3_libversion() of the linked library.
func Version() string { return C.GoString(C.sqlite3_libversion()) }

func (db *DB) errLocked(rc C.int) error {
	msg := ""
	if db.h != nil {
		msg = C.GoString(C.sqlite3_errmsg(db.h))
	}
	return &Error{Code: int(rc), Msg: msg}
}

// Exec runs one or more statements with optional parameters. Rows produced
// by the statements are discarded; use Query for result sets.
func (db *DB) Exec(query string, args ...any) error {
	db.mu.Lock()
	defer db.mu.Unlock()
	if db.h == nil {
		return errors.New("sqlite: connection closed")
	}
	return db.execLocked(query, args...)
}

// execLocked prepares and steps every statement in query, in order.
// sqlite3_prepare_v2 compiles one statement at a time; pzTail exposes the
// remainder, which we re-prepare in a loop so multi-statement SQL (migrations)
// works. The same args are bound to every statement that takes parameters.
func (db *DB) execLocked(query string, args ...any) error {
	remaining := query
	for {
		if strings.TrimSpace(strings.Trim(remaining, " \t\r\n;")) == "" {
			return nil
		}
		s := C.CString(remaining)
		var tail *C.char
		var stmt *C.sqlite3_stmt
		rc := C.sqlite3_prepare_v2(db.h, s, C.int(-1), &stmt, &tail)
		if rc != 0 {
			C.free(unsafe.Pointer(s))
			return db.errLocked(rc)
		}
		if stmt == nil {
			C.free(unsafe.Pointer(s))
			return nil
		}
		bindErr := db.bindLocked(stmt, args...)
		stepErr := bindErr
		if bindErr == nil {
			for {
				rc := C.sqlite3_step(stmt)
				if rc == codeDone {
					break
				}
				if rc != codeRow {
					stepErr = db.errLocked(rc)
					break
				}
				// Drain rows (Exec discards results).
			}
		}
		C.sqlite3_finalize(stmt)
		// tail points into s; copy out the remainder BEFORE freeing s.
		var rest string
		if tail != nil {
			rest = C.GoString(tail)
		}
		C.free(unsafe.Pointer(s))
		if stepErr != nil {
			return stepErr
		}
		if tail == nil {
			return nil
		}
		if strings.TrimSpace(rest) == "" {
			return nil
		}
		remaining = rest
	}
}

// Query prepares and binds a statement and returns a Rows cursor.
func (db *DB) Query(query string, args ...any) (*Rows, error) {
	db.mu.Lock()
	defer db.mu.Unlock()
	if db.h == nil {
		return nil, errors.New("sqlite: connection closed")
	}
	s := C.CString(query)
	defer C.free(unsafe.Pointer(s))
	var stmt *C.sqlite3_stmt
	rc := C.sqlite3_prepare_v2(db.h, s, C.int(-1), &stmt, nil)
	if rc != 0 {
		return nil, db.errLocked(rc)
	}
	if stmt == nil {
		return &Rows{db: db}, nil
	}
	n := int(C.sqlite3_column_count(stmt))
	cols := make([]string, n)
	for i := 0; i < n; i++ {
		cols[i] = C.GoString(C.sqlite3_column_name(stmt, C.int(i)))
	}
	if err := db.bindLocked(stmt, args...); err != nil {
		C.sqlite3_finalize(stmt)
		return nil, err
	}
	return &Rows{db: db, stmt: stmt, cols: cols}, nil
}

func (db *DB) bindLocked(stmt *C.sqlite3_stmt, args ...any) error {
	n := int(C.sqlite3_bind_parameter_count(stmt))
	if len(args) != n {
		return fmt.Errorf("sqlite: statement expects %d parameters, got %d", n, len(args))
	}
	for i, a := range args {
		if err := bindValue(stmt, C.int(i+1), a); err != nil {
			return err
		}
	}
	return nil
}

func bindValue(stmt *C.sqlite3_stmt, idx C.int, v any) error {
	switch x := v.(type) {
	case nil:
		if rc := C.sqlite3_bind_null(stmt, idx); rc != 0 {
			return rcErr(rc)
		}
	case bool:
		var iv int64
		if x {
			iv = 1
		}
		if rc := C.sqlite3_bind_int64(stmt, idx, C.longlong(iv)); rc != 0 {
			return rcErr(rc)
		}
	case int:
		if rc := C.sqlite3_bind_int64(stmt, idx, C.longlong(int64(x))); rc != 0 {
			return rcErr(rc)
		}
	case int64:
		if rc := C.sqlite3_bind_int64(stmt, idx, C.longlong(x)); rc != 0 {
			return rcErr(rc)
		}
	case float64:
		if rc := C.sqlite3_bind_double(stmt, idx, C.double(x)); rc != 0 {
			return rcErr(rc)
		}
	case string:
		if strings.ContainsRune(x, 0) {
			return errors.New("sqlite: strings containing NUL cannot be bound (use []byte support if ever needed)")
		}
		s := C.CString(x)
		defer C.free(unsafe.Pointer(s))
		if rc := C.sqlite3_bind_text(stmt, idx, s, C.int(len(x)), C.SQLITE_TRANSIENT_CGO); rc != 0 {
			return rcErr(rc)
		}
	default:
		return fmt.Errorf("sqlite: unsupported bind type %T", v)
	}
	return nil
}

func rcErr(rc C.int) error { return &Error{Code: int(rc), Msg: "bind failed"} }

// LastInsertRowID returns sqlite3_last_insert_rowid for the connection.
func (db *DB) LastInsertRowID() (int64, error) {
	db.mu.Lock()
	defer db.mu.Unlock()
	if db.h == nil {
		return 0, errors.New("sqlite: connection closed")
	}
	return int64(C.sqlite3_last_insert_rowid(db.h)), nil
}

// Changes returns the number of rows modified by the most recent statement.
func (db *DB) Changes() (int, error) {
	db.mu.Lock()
	defer db.mu.Unlock()
	if db.h == nil {
		return 0, errors.New("sqlite: connection closed")
	}
	return int(C.sqlite3_changes(db.h)), nil
}

// Transaction runs fn inside BEGIN/COMMIT, rolling back on error. Nested
// calls join the outer transaction (no second BEGIN; the store layer
// decides transaction boundaries). Policy: if a nested fn returns an
// error the transaction is marked dirty and the outer COMMIT is refused
// (rolled back) even if the outer fn ignores the nested error. Callers
// must not ignore nested errors; the dirty flag is a safety net.
func (db *DB) Transaction(fn func(*DB) error) error {
	db.mu.Lock()
	outer := !db.inTx
	db.inTx = true
	db.mu.Unlock()
	if outer {
		if err := db.Exec("BEGIN"); err != nil {
			db.mu.Lock()
			db.inTx = false
			db.mu.Unlock()
			return err
		}
	}
	err := fn(db)
	if !outer {
		if err != nil {
			db.mu.Lock()
			db.txErr = true
			db.mu.Unlock()
		}
		return err
	}
	db.mu.Lock()
	dirty := db.txErr
	db.inTx = false
	db.txErr = false
	db.mu.Unlock()
	if err != nil {
		_ = db.Exec("ROLLBACK")
		return err
	}
	if dirty {
		_ = db.Exec("ROLLBACK")
		return errors.New("sqlite: transaction rolled back: nested function returned an error")
	}
	if cerr := db.Exec("COMMIT"); cerr != nil {
		_ = db.Exec("ROLLBACK")
		return cerr
	}
	return nil
}

// Rows is a forward-only cursor over one prepared statement.
type Rows struct {
	db     *DB
	stmt   *C.sqlite3_stmt
	cols   []string
	err    error
	closed bool
}

// Columns returns the result column names.
func (r *Rows) Columns() []string { return r.cols }

// Next advances the cursor. It returns false at end of rows or on error
// (check Err).
func (r *Rows) Next() bool {
	if r.closed || r.stmt == nil {
		return false
	}
	r.db.mu.Lock()
	defer r.db.mu.Unlock()
	if r.closed || r.stmt == nil {
		return false
	}
	rc := C.sqlite3_step(r.stmt)
	switch rc {
	case codeDone:
		r.closeLocked()
		return false
	case codeRow:
		return true
	default:
		r.err = r.db.errLocked(rc)
		r.closeLocked()
		return false
	}
}

// Err returns the first error encountered while stepping, if any.
func (r *Rows) Err() error { return r.err }

// Close finalises the statement. Idempotent.
func (r *Rows) Close() error {
	r.db.mu.Lock()
	defer r.db.mu.Unlock()
	r.closeLocked()
	return nil
}

func (r *Rows) closeLocked() {
	if r.closed {
		return
	}
	r.closed = true
	if r.stmt != nil {
		C.sqlite3_finalize(r.stmt)
		r.stmt = nil
	}
}

// Scan copies the current row into dest pointers. Supported destination
// types: *string, *int64, *float64, *any. NULL maps to "" / 0 / 0 / nil.
// Scan reads the current row. Lifecycle contract: Rows must be fully
// consumed or closed before DB.Close (single-owner lifecycle; Close
// finalizes statements, so a concurrent Close during Scan would race).
func (r *Rows) Scan(dest ...any) error {
	if r.closed || r.stmt == nil {
		return errors.New("sqlite: rows closed")
	}
	ncol := int(C.sqlite3_column_count(r.stmt))
	if len(dest) != ncol {
		return fmt.Errorf("sqlite: row has %d columns, Scan given %d destinations", ncol, len(dest))
	}
	for i, d := range dest {
		ctype := int(C.sqlite3_column_type(r.stmt, C.int(i)))
		switch dst := d.(type) {
		case *string:
			if ctype == typeNull {
				*dst = ""
			} else {
				*dst = C.GoString(C.sqlite3_column_text(r.stmt, C.int(i)))
			}
		case *int64:
			if ctype == typeNull {
				*dst = 0
			} else {
				*dst = int64(C.sqlite3_column_int64(r.stmt, C.int(i)))
			}
		case *float64:
			if ctype == typeNull {
				*dst = 0
			} else {
				*dst = float64(C.sqlite3_column_double(r.stmt, C.int(i)))
			}
		case *any:
			switch ctype {
			case typeNull:
				*dst = nil
			case typeInteger:
				*dst = int64(C.sqlite3_column_int64(r.stmt, C.int(i)))
			case typeFloat:
				*dst = float64(C.sqlite3_column_double(r.stmt, C.int(i)))
			default:
				*dst = C.GoString(C.sqlite3_column_text(r.stmt, C.int(i)))
			}
		default:
			return fmt.Errorf("sqlite: unsupported scan destination %T", d)
		}
	}
	return nil
}
