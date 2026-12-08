package store

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

var ctx = context.Background()

func TestOpenCreatesTheSchema(t *testing.T) {
	file := filepath.Join(t.TempDir(), "server.db")
	db, err := Open(ctx, file, "wal")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	migrations, _ := Migrations()
	if v, err := Version(ctx, db); err != nil || v != len(migrations) {
		t.Errorf("Version = %d, %v; want %d", v, err, len(migrations))
	}
	for _, table := range []string{"products", "images", "releases", "channels", "users", "sessions",
		"api_keys", "audit_log", "daily_counts", "product_groups"} {
		var n int
		if err := db.QueryRowContext(ctx,
			`SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name = ?`, table).Scan(&n); err != nil || n != 1 {
			t.Errorf("table %s is missing (%v)", table, err)
		}
	}
	var mode string
	if err := db.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&mode); err != nil || mode != "wal" {
		t.Errorf("journal_mode = %q, %v; want wal", mode, err)
	}
}

func TestOpenAgainChangesNothing(t *testing.T) {
	file := filepath.Join(t.TempDir(), "server.db")
	db, err := Open(ctx, file, "wal")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO products (name, public_key_pem, created_at) VALUES ('thermostat', 'key', 1)`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	db, err = Open(ctx, file, "wal")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var name string
	if err := db.QueryRowContext(ctx, `SELECT name FROM products`).Scan(&name); err != nil || name != "thermostat" {
		t.Errorf("product after reopening: %q, %v", name, err)
	}
}

func TestForeignKeysAreEnforced(t *testing.T) {
	db, err := Open(ctx, filepath.Join(t.TempDir(), "server.db"), "wal")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// Several connections, since the pragma must be set on each, not just the first.
	for i := 0; i < 3; i++ {
		_, err := db.ExecContext(ctx, `INSERT INTO images (product_id, sha256, size, created_at)
			VALUES (42, 'abc', 1, 1)`)
		if err == nil || !strings.Contains(err.Error(), "FOREIGN KEY") {
			t.Errorf("an image for a missing product was stored (err %v)", err)
		}
	}
}

func TestANewerDatabaseIsRefused(t *testing.T) {
	file := filepath.Join(t.TempDir(), "server.db")
	db, err := Open(ctx, file, "wal")
	if err != nil {
		t.Fatal(err)
	}
	migrations, _ := Migrations()
	if _, err := db.ExecContext(ctx, `INSERT INTO schema_migrations VALUES (?, 'from the future', 0)`,
		len(migrations)+1); err != nil {
		t.Fatal(err)
	}
	db.Close()

	_, err = Open(ctx, file, "wal")
	if err == nil || !strings.Contains(err.Error(), "used by a newer version") {
		t.Errorf("want a refusal, got %v", err)
	}
}

func TestLaterMigrationsRunInOrderAndAFailureRollsBack(t *testing.T) {
	file := filepath.Join(t.TempDir(), "server.db")
	first := []Migration{{1, "0001_a.sql", `CREATE TABLE a (x INTEGER);`}}
	db, err := open(ctx, file, "wal", first)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()

	broken := append(first, Migration{2, "0002_b.sql", `CREATE TABLE b (x INTEGER); INSERT INTO nope VALUES (1);`})
	if _, err := open(ctx, file, "wal", broken); err == nil || !strings.Contains(err.Error(), "0002_b.sql") {
		t.Fatalf("want migration 0002 to fail, got %v", err)
	}

	fixed := append(first, Migration{2, "0002_b.sql", `CREATE TABLE b (x INTEGER); INSERT INTO a VALUES (1);`})
	db, err = open(ctx, file, "wal", fixed)
	if err != nil {
		t.Fatalf("the fixed migration didn't run, so the broken one left something behind: %v", err)
	}
	defer db.Close()
	if v, _ := Version(ctx, db); v != 2 {
		t.Errorf("Version = %d, want 2", v)
	}
}

func TestMigrationFilesMustBeNumberedWithoutGaps(t *testing.T) {
	for name, files := range map[string]fstest.MapFS{
		"bad name": {"m/0001_initial.sql": {}, "m/second.sql": {}},
		"gap":      {"m/0001_initial.sql": {}, "m/0003_third.sql": {}},
		"twice":    {"m/0001_initial.sql": {}, "m/0001_again.sql": {}},
	} {
		if _, err := readMigrations(files, "m"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	m, err := readMigrations(fstest.MapFS{"m/0002_b.sql": {Data: []byte("B")}, "m/0001_a.sql": {Data: []byte("A")}}, "m")
	if err != nil || len(m) != 2 || m[0].SQL != "A" || m[1].Version != 2 {
		t.Errorf("readMigrations = %+v, %v", m, err)
	}
}

func journalMode(t *testing.T, db *sql.DB) string {
	t.Helper()
	var mode string
	if err := db.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&mode); err != nil {
		t.Fatal(err)
	}
	return mode
}

func TestJournalModes(t *testing.T) {
	file := filepath.Join(t.TempDir(), "server.db")
	db, err := Open(ctx, file, "wal")
	if err != nil {
		t.Fatal(err)
	}
	if got := journalMode(t, db); got != "wal" {
		t.Errorf("journal mode %q, want wal", got)
	}
	db.Close()

	// A database made in WAL mode moves to rollback mode, for a DATA_DIR moved onto NFS.
	db, err = Open(ctx, file, "delete")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for i := 0; i < 3; i++ {
		if got := journalMode(t, db); got != "delete" {
			t.Errorf("journal mode %q, want delete", got)
		}
		if err := Audit(ctx, db, "test", "test", "", nil); err != nil {
			t.Fatal(err)
		}
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(file + suffix); err == nil {
			t.Errorf("%s exists in delete mode", file+suffix)
		}
	}
	if _, err := Open(ctx, file, "truncate"); err == nil {
		t.Error("an unknown journal mode was accepted")
	}
}
