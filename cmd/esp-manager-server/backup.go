package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/richarddeweerd/esp-manager-server/internal/backup"
	"github.com/richarddeweerd/esp-manager-server/internal/config"
	"github.com/richarddeweerd/esp-manager-server/internal/store"
)

// backupCmd writes a backup of DATA_DIR to file, or to standard output for "-". A file is
// written next to its final name first, so a failed backup never leaves half a file behind.
func backupCmd(ctx context.Context, file string, e env) int {
	dataDir, journalMode, code := dataSettings(e)
	if code != exitOK {
		return code
	}
	db, err := store.Open(ctx, filepath.Join(dataDir, "server.db"), journalMode)
	if err != nil {
		fmt.Fprintf(e.stderr, "esp-manager-server: opening the database: %v\n", err)
		return exitFailed
	}
	defer db.Close()

	var out io.Writer = e.stdout
	var tmp *os.File
	if file != "-" {
		tmp, err = os.CreateTemp(filepath.Dir(file), "."+filepath.Base(file)+".*")
		if err != nil {
			fmt.Fprintf(e.stderr, "esp-manager-server: %v\n", err)
			return exitFailed
		}
		defer os.Remove(tmp.Name())
		defer tmp.Close()
		out = tmp
	}
	sum, err := backup.Write(ctx, db, dataDir, out)
	if err == nil && tmp != nil {
		if err = tmp.Sync(); err == nil {
			if err = tmp.Close(); err == nil {
				err = os.Rename(tmp.Name(), file)
			}
		}
	}
	if err != nil {
		fmt.Fprintf(e.stderr, "esp-manager-server: backup failed: %v\n", err)
		return exitFailed
	}
	fmt.Fprintf(e.stderr, "backed up %d products and %d images (%d bytes before compression)\n",
		sum.Products, sum.Images, sum.Bytes)
	return exitOK
}

// restoreCmd unpacks a backup from file, or standard input for "-", into DATA_DIR, which must
// have no database: restore before the server first starts on a new volume.
func restoreCmd(ctx context.Context, file string, e env) int {
	dataDir, journalMode, code := dataSettings(e)
	if code != exitOK {
		return code
	}
	in := e.stdin
	if file != "-" {
		f, err := os.Open(file)
		if err != nil {
			fmt.Fprintf(e.stderr, "esp-manager-server: %v\n", err)
			return exitFailed
		}
		defer f.Close()
		in = f
	}
	sum, err := backup.Restore(ctx, in, dataDir, journalMode)
	if err != nil {
		fmt.Fprintf(e.stderr, "esp-manager-server: restore failed: %v\n", err)
		return exitFailed
	}
	fmt.Fprintf(e.stderr, "restored %d products and %d images into %s\n", sum.Products, sum.Images, dataDir)
	return exitOK
}

// dataSettings reads DATA_DIR and SQLITE_JOURNAL_MODE as the server does, and makes the folder.
func dataSettings(e env) (dataDir, journalMode string, code int) {
	dataDir = config.DefaultDataDir
	if v, ok := e.getenv("DATA_DIR"); ok && strings.TrimSpace(v) != "" {
		dataDir = strings.TrimSpace(v)
	}
	journalMode, err := config.JournalMode(e.getenv)
	if err != nil {
		fmt.Fprintf(e.stderr, "esp-manager-server: %v\n", err)
		return "", "", exitConfig
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		fmt.Fprintf(e.stderr, "esp-manager-server: %v\n", err)
		return "", "", exitFailed
	}
	return dataDir, journalMode, exitOK
}
