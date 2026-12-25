package store

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"chronicle/internal/sqlite"
)

// ErrInvalid marks caller-input errors (empty title, bad status) so the HTTP
// layer can map them to 400 without string matching.
var ErrInvalid = errors.New("chronicle: invalid input")

// ErrReadOnly is returned by every mutating store operation when the
// underlying SQLite handle was opened read-only (read-only mode is enforced
// twice: library-level SQLITE_READONLY plus this guard, and again at the
// HTTP layer as 405).
var ErrReadOnly = errors.New("chronicle: store is read-only")

// Options configures Store.Open.
type Options struct {
	// Path is the SQLite database file. Created if missing (read-write mode).
	Path string
	// ReadOnly opens the handle with SQLITE_OPEN_READONLY: every mutation
	// fails with ErrReadOnly before reaching SQLite, and SQLite itself would
	// also reject writes (code 8) if the guard were bypassed.
	ReadOnly bool
	// Actor names the audit_log actor for writes performed by this store
	// (default "analyst").
	Actor string
	// Now supplies timestamps (default time.Now, normalised to UTC RFC3339).
	Now func() time.Time
}

// Store wraps a SQLite connection plus the Chronicle schema semantics:
// soft-delete tombstones, append-only audit, note history, read-only mode.
type Store struct {
	db    *sqlite.DB
	ro    bool
	actor string
	now   func() time.Time
	// writeMu serializes ALL top-level write methods on the shared
	// connection: sqlite LastInsertRowID()/Changes() are connection-global,
	// so concurrent writers interleave rowid reads (C04 M3). Reads take no
	// lock (statement-level mutex in the sqlite wrapper is sufficient).
	writeMu sync.Mutex
}

// Open opens (or creates) the Chronicle database and brings the schema up to
// date. In read-write mode it applies embedded forward-only migrations and
// verifies integrity with PRAGMA quick_check (fail-closed). In read-only mode
// it requires an existing, already-migrated schema and refuses to start if
// migrations are pending.
func Open(opts Options) (*Store, error) {
	if opts.Path == "" {
		return nil, errors.New("store: Path is required")
	}
	actor := opts.Actor
	if actor == "" {
		actor = "analyst"
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	db, err := sqlite.Open(opts.Path, sqlite.Opts{ReadOnly: opts.ReadOnly})
	if err != nil {
		return nil, fmt.Errorf("store: open %s: %w", opts.Path, err)
	}
	if !opts.ReadOnly {
		// Plan D-6: the database file is private to its owner (0600).
		if err := os.Chmod(opts.Path, 0600); err != nil {
			db.Close()
			return nil, fmt.Errorf("store: chmod %s: %w", opts.Path, err)
		}
	}
	s := &Store{db: db, ro: opts.ReadOnly, actor: actor, now: now}
	if opts.ReadOnly {
		up, err := s.needsMigration()
		if err != nil {
			db.Close()
			return nil, err
		}
		if up {
			db.Close()
			return nil, errors.New("store: database has pending migrations; open read-write first (forward-only policy, plan D-4)")
		}
	} else {
		migs, err := EmbeddedMigrations()
		if err != nil {
			db.Close()
			return nil, err
		}
		if err := ApplyMigrations(db, migs, now); err != nil {
			db.Close()
			return nil, err
		}
		if err := s.quickCheck(); err != nil {
			db.Close()
			return nil, err
		}
	}
	return s, nil
}

// Close releases the database. Idempotent.
func (s *Store) Close() error { return s.db.Close() }

// ReadOnly reports whether the store is in read-only mode.
func (s *Store) ReadOnly() bool { return s.ro }

// Actor returns the audit actor configured for this store.
func (s *Store) Actor() string { return s.actor }

// DB exposes the underlying connection for read paths owned by other
// milestones (timeline, correlate). Mutating helpers live in this package.
func (s *Store) DB() *sqlite.DB { return s.db }

func (s *Store) guardWrite() error {
	if s.ro {
		return ErrReadOnly
	}
	return nil
}

func (s *Store) ts() string {
	return s.now().UTC().Format(time.RFC3339)
}

func (s *Store) quickCheck() error {
	rows, err := s.db.Query("PRAGMA quick_check")
	if err != nil {
		return fmt.Errorf("store: quick_check: %w", err)
	}
	defer rows.Close()
	if rows.Next() {
		var msg string
		if err := rows.Scan(&msg); err != nil {
			return err
		}
		if msg != "ok" {
			return fmt.Errorf("store: integrity check failed: %s", msg)
		}
	}
	return rows.Err()
}

// needsMigration reports whether schema_migrations is missing or behind the
// embedded migration set.
func (s *Store) needsMigration() (bool, error) {
	rows, err := s.db.Query(
		"SELECT count(*) FROM sqlite_master WHERE type='table' AND name='schema_migrations'")
	if err != nil {
		return false, err
	}
	defer rows.Close()
	var n int64
	if rows.Next() {
		if err := rows.Scan(&n); err != nil {
			return false, err
		}
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	if n == 0 {
		return true, nil // no migration table at all
	}
	applied, err := AppliedVersions(s.db)
	if err != nil {
		return false, err
	}
	migs, err := EmbeddedMigrations()
	if err != nil {
		return false, err
	}
	have := make(map[int]bool, len(applied))
	for _, a := range applied {
		have[a.Version] = true
	}
	for _, m := range migs {
		if !have[m.Version] {
			return true, nil
		}
	}
	return false, nil
}

// anyStr converts a scanned column value (NULL or TEXT) to *string.
func anyStr(v any) *string {
	if v == nil {
		return nil
	}
	switch x := v.(type) {
	case string:
		return &x
	default:
		s := fmt.Sprint(x)
		return &s
	}
}
