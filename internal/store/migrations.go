// Package store owns the schema lifecycle (plan §3 D-4, §4).
//
// Migrations are forward-only numbered SQL files embedded with go:embed,
// applied in version order by ApplyMigrations. Each migration is idempotent
// (CREATE ... IF NOT EXISTS) and wrapped in a transaction; any failure
// aborts startup fail-closed. There are no down-migrations: recovery is a
// restore of a backup copy (§6).
package store

import (
	"crypto/sha256"
	"embed"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"
	"time"

	"chronicle/internal/sqlite"
)

// migrationFS carries the numbered migrations. Tests substitute their own
// fstest.MapFS to exercise LoadMigrations/ApplyMigrations without touching
// the real files.
//
//go:embed migrations/*.sql
var migrationFS embed.FS

// Migration is one forward-only numbered schema migration.
type Migration struct {
	Version  int
	Name     string
	SQL      string
	Checksum string // sha256 hex of the SQL bytes
}

// LoadMigrations reads every *.sql under fsys's "migrations" directory,
// parses the leading version number from the file name (NNN_name.sql),
// rejects duplicates, and returns the migrations sorted by version.
func LoadMigrations(fsys fs.FS) ([]Migration, error) {
	entries, err := fs.ReadDir(fsys, "migrations")
	if err != nil {
		return nil, fmt.Errorf("migrations: read dir: %w", err)
	}
	seen := map[int]string{}
	var out []Migration
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".sql") {
			continue
		}
		prefix := name
		if i := strings.IndexByte(name, '_'); i >= 0 {
			prefix = name[:i]
		}
		v, err := strconv.Atoi(prefix)
		if err != nil {
			return nil, fmt.Errorf("migrations: %q: bad version prefix %q", name, prefix)
		}
		if prev, ok := seen[v]; ok {
			return nil, fmt.Errorf("migrations: duplicate version %d: %q and %q", v, prev, name)
		}
		seen[v] = name
		data, err := fs.ReadFile(fsys, "migrations/"+name)
		if err != nil {
			return nil, fmt.Errorf("migrations: %q: %w", name, err)
		}
		sum := sha256.Sum256(data)
		out = append(out, Migration{
			Version:  v,
			Name:     name,
			SQL:      string(data),
			Checksum: fmt.Sprintf("%x", sum),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version < out[j].Version })
	return out, nil
}

// EmbeddedMigrations returns the migrations compiled into the binary.
func EmbeddedMigrations() ([]Migration, error) { return LoadMigrations(migrationFS) }

// AppliedVersion is one row of schema_migrations.
type AppliedVersion struct {
	Version   int
	AppliedAt string
	Checksum  string
}

// AppliedVersions lists the migrations recorded in the database, ascending.
func AppliedVersions(db *sqlite.DB) ([]AppliedVersion, error) {
	rows, err := db.Query("SELECT version, applied_at, checksum FROM schema_migrations ORDER BY version")
	if err != nil {
		// A missing table means "nothing applied yet", which callers treat
		// as empty; but a real error must surface.
		return nil, err
	}
	defer rows.Close()
	var out []AppliedVersion
	for rows.Next() {
		var (
			v   int64
			at  string
			sum string
		)
		if err := rows.Scan(&v, &at, &sum); err != nil {
			return nil, err
		}
		out = append(out, AppliedVersion{Version: int(v), AppliedAt: at, Checksum: sum})
	}
	return out, rows.Err()
}

// ApplyMigrations applies every migration not yet recorded in schema_migrations,
// in version order, each inside its own transaction. Already-applied versions
// are verified against their recorded checksum; a mismatch aborts (fail-closed)
// because it means the binary and the database disagree. now supplies the
// applied_at timestamp (injectable for deterministic tests).
func ApplyMigrations(db *sqlite.DB, migrations []Migration, now func() time.Time) error {
	const bootstrap = `CREATE TABLE IF NOT EXISTS schema_migrations (
		version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL, checksum TEXT NOT NULL)`
	if err := db.Exec(bootstrap); err != nil {
		return fmt.Errorf("migrations: bootstrap schema_migrations: %w", err)
	}
	applied, err := AppliedVersions(db)
	if err != nil {
		return fmt.Errorf("migrations: read schema_migrations: %w", err)
	}
	done := make(map[int]string, len(applied))
	for _, a := range applied {
		done[a.Version] = a.Checksum
	}
	for _, m := range migrations {
		if sum, ok := done[m.Version]; ok {
			if sum != m.Checksum {
				return fmt.Errorf(
					"migrations: version %d (%s) checksum mismatch: db=%s file=%s; refusing to start (fail-closed)",
					m.Version, m.Name, sum, m.Checksum)
			}
			continue
		}
		at := now().UTC().Format(time.RFC3339)
		if err := db.Transaction(func(tx *sqlite.DB) error {
			if err := tx.Exec(m.SQL); err != nil {
				return fmt.Errorf("migrations: apply %d (%s): %w", m.Version, m.Name, err)
			}
			if err := tx.Exec(
				"INSERT INTO schema_migrations (version, applied_at, checksum) VALUES (?, ?, ?)",
				m.Version, at, m.Checksum); err != nil {
				return fmt.Errorf("migrations: record %d: %w", m.Version, err)
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}
