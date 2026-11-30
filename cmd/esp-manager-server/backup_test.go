package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBackupAndRestoreCommands(t *testing.T) {
	cmd := func(dataDir, stdin string, args ...string) (int, string, string) {
		e, stdout, stderr := testEnv(map[string]string{"DATA_DIR": dataDir, "SQLITE_JOURNAL_MODE": "delete"})
		e.stdin = strings.NewReader(stdin)
		code := run(context.Background(), args, e)
		return code, stdout.String(), stderr.String()
	}
	source := t.TempDir()
	key := filepath.Join("..", "..", "internal", "server", "testdata", "signed", "public.pem")
	if code, _, errOut := cmd(source, "", "add-product", "thermostat", key); code != exitOK {
		t.Fatalf("add-product: %q", errOut)
	}

	out := filepath.Join(t.TempDir(), "backup.tar.gz")
	if code, _, errOut := cmd(source, "", "backup", out); code != exitOK || !strings.Contains(errOut, "backed up 1 products") {
		t.Fatalf("backup: %d %q", code, errOut)
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(out), ".backup.tar.gz.*")); len(left) != 0 {
		t.Errorf("a temporary file was left: %v", left)
	}
	// To standard output, for kubectl exec or docker exec.
	code, stdout, _ := cmd(source, "", "backup", "-")
	if code != exitOK || !strings.HasPrefix(stdout, "\x1f\x8b") {
		t.Fatalf("backup to standard output: %d, %d bytes", code, len(stdout))
	}

	target := filepath.Join(t.TempDir(), "data")
	if code, _, errOut := cmd(target, "", "restore", out); code != exitOK || !strings.Contains(errOut, "restored 1 products") {
		t.Fatalf("restore: %d %q", code, errOut)
	}
	// The restored server knows the product: adding it again fails.
	if code, _, _ := cmd(target, "", "add-product", "thermostat", key); code != exitFailed {
		t.Error("the restored database lacks the product")
	}
	if code, _, errOut := cmd(target, stdout, "restore", "-"); code != exitFailed || !strings.Contains(errOut, "empty") {
		t.Errorf("restoring over data: %d %q", code, errOut)
	}
	other := t.TempDir()
	if code, _, errOut := cmd(other, stdout, "restore", "-"); code != exitOK {
		t.Errorf("restore from standard input: %q", errOut)
	}

	// A backup that can't be written leaves nothing and says so.
	if code, _, errOut := cmd(source, "", "backup", filepath.Join(t.TempDir(), "no", "such", "dir.tar.gz")); code != exitFailed || errOut == "" {
		t.Errorf("backup into a missing folder: %d %q", code, errOut)
	}
	if code, _, _ := cmd(source, "", "backup"); code != exitUsage {
		t.Errorf("backup without a file: %d", code)
	}
	if code, _, _ := cmd(source, "", "restore", "a", "b"); code != exitUsage {
		t.Errorf("restore with two files: %d", code)
	}
	if _, err := os.Stat(filepath.Join(source, "server.db")); err != nil {
		t.Error(err)
	}
}
