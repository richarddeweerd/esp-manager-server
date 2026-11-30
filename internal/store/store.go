// Package store opens the server's SQLite database and keeps its schema up to date.
//
// Schema changes are numbered SQL files in migrations/ (0001_initial.sql, 0002_….sql, …), run in
// order at start-up, each in its own transaction. A database that an earlier version created is
// brought up to date; one that a newer version changed is refused, since this version doesn't
// know what the newer one did.
package store

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"time"

	_ "modernc.org/sqlite" // registers the "sqlite" driver
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

// Migration is one numbered schema change.
type Migration struct {
	Version int
	Name    string
	SQL     string
}

var migrationName = regexp.MustCompile(`^(\d{4})_[a-z0-9_]+\.sql$`)

// Migrations returns the built-in schema changes in order.
func Migrations() ([]Migration, error) { return readMigrations(migrationFiles, "migrations") }

func readMigrations(fsys fs.FS, dir string) ([]Migration, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, err
	}
	var out []Migration
	for _, e := range entries {
		m := migrationName.FindStringSubmatch(e.Name())
		if m == nil {
			return nil, fmt.Errorf("migration %s isn't named NNNN_name.sql", e.Name())
		}
		data, err := fs.ReadFile(fsys, path.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		v, _ := strconv.Atoi(m[1])
		out = append(out, Migration{Version: v, Name: e.Name(), SQL: string(data)})
	}
	slices.SortFunc(out, func(a, b Migration) int { return a.Version - b.Version })
	for i, m := range out {
		if m.Version != i+1 {
			return nil, fmt.Errorf("migration %s: expected number %04d", m.Name, i+1)
		}
	}
	return out, nil
}

// Open opens (creating it if needed) the database at file with foreign keys on, and runs the
// migrations it lacks. journalMode is "wal" or "delete" (config.JournalWAL, config.JournalDelete):
// delete for a file on NFS, where WAL's shared memory doesn't work.
func Open(ctx context.Context, file, journalMode string) (*sql.DB, error) {
	migrations, err := Migrations()
	if err != nil {
		return nil, err
	}
	return open(ctx, file, journalMode, migrations)
}

func open(ctx context.Context, file, journalMode string, migrations []Migration) (*sql.DB, error) {
	var pragmas []string
	switch journalMode {
	case "wal":
		// NORMAL is safe against power loss in WAL mode; only the last commits can be lost.
		pragmas = []string{"journal_mode(WAL)", "synchronous(NORMAL)"}
	case "delete":
		// In rollback mode only FULL is.
		pragmas = []string{"journal_mode(DELETE)", "synchronous(FULL)"}
	default:
		return nil, fmt.Errorf("journal mode %q: it must be wal or delete", journalMode)
	}
	q := url.Values{}
	for _, p := range append(pragmas, "foreign_keys(1)", "busy_timeout(5000)") {
		q.Add("_pragma", p)
	}
	q.Set("_txlock", "immediate")
	db, err := sql.Open("sqlite", "file:"+file+"?"+q.Encode())
	if err != nil {
		return nil, err
	}
	if err := migrate(ctx, db, migrations); err != nil {
		db.Close()
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return db, nil
}

// Version returns the schema version of db: the number of the last migration run.
func Version(ctx context.Context, db *sql.DB) (int, error) {
	var v int
	err := db.QueryRowContext(ctx, `SELECT coalesce(max(version), 0) FROM schema_migrations`).Scan(&v)
	return v, err
}

func migrate(ctx context.Context, db *sql.DB, migrations []Migration) error {
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version    INTEGER PRIMARY KEY,
		name       TEXT    NOT NULL,
		applied_at INTEGER NOT NULL
	)`); err != nil {
		return fmt.Errorf("creating schema_migrations: %w", err)
	}
	current, err := Version(ctx, db)
	if err != nil {
		return err
	}
	if current > len(migrations) {
		return fmt.Errorf("the database has schema version %d, but this version of the server "+
			"only knows up to %d: it was used by a newer version, run that one or restore a backup",
			current, len(migrations))
	}
	for _, m := range migrations[current:] {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, m.SQL); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %s: %w", m.Name, err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)`,
			m.Version, m.Name, time.Now().Unix()); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %s: %w", m.Name, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("migration %s: %w", m.Name, err)
		}
	}
	return nil
}
