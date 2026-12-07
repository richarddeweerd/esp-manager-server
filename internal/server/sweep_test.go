package server

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTheSweepRemovesOnlyOldFilesNothingRefersTo(t *testing.T) {
	f := newUploadFixture(t)
	one := newRelease("1.0.0", "image one")
	f.expect(f.upload(one, "stable"), http.StatusCreated, "")
	known := f.s.imagePath("thermostat", one.fields["sha256"].(string))

	images := filepath.Join(f.s.cfg.DataDir, "images")
	write := func(name string, age time.Duration) string {
		file := filepath.Join(images, filepath.FromSlash(name))
		os.MkdirAll(filepath.Dir(file), 0o700)
		if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		at := time.Now().Add(-age)
		os.Chtimes(file, at, at)
		return file
	}
	orphan := strings.Repeat("a", 64)
	gone := []string{
		write(".incoming/0123456789abcdef", 2*time.Hour),
		write("thermostat/"+orphan+".bin", 2*time.Hour),
	}
	kept := []string{
		write(".incoming/fedcba9876543210", time.Minute), // an upload in progress
		write("thermostat/"+strings.Repeat("b", 64)+".bin", time.Minute),
		write("thermostat/notes.txt", 2*time.Hour), // not the server's
		write("unknown/"+orphan+".bin", 2*time.Hour),
	}
	at := time.Now().Add(-2 * time.Hour)
	os.Chtimes(known, at, at)
	kept = append(kept, known)

	f.s.sweep(context.Background(), time.Now())
	for _, file := range gone {
		if _, err := os.Stat(file); !os.IsNotExist(err) {
			t.Errorf("%s is still there", file)
		}
	}
	for _, file := range kept {
		if _, err := os.Stat(file); err != nil {
			t.Errorf("%s was removed: %v", file, err)
		}
	}
}
