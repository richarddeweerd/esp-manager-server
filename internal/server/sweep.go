package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/richarddeweerd/esp-manager-server/internal/store"
)

// sweepAfter is how old a file must be before the sweep removes it, so it never touches an upload
// in progress.
const sweepAfter = time.Hour

// sweep removes files nothing refers to: temporary uploads left by a crash, and images the database
// doesn't know because a publish failed after placing them. It runs at start-up and every
// purgeEvery.
func (s *Server) sweep(ctx context.Context, now time.Time) {
	images := filepath.Join(s.cfg.DataDir, "images")
	old := func(e os.DirEntry) bool {
		info, err := e.Info()
		return err == nil && info.Mode().IsRegular() && now.Sub(info.ModTime()) > sweepAfter
	}
	remove := func(file, why string) {
		if err := os.Remove(file); err != nil {
			s.log.Error("removing a left-over file", "file", file, "error", err.Error())
			return
		}
		s.log.Info("removed a left-over file", "file", file, "reason", why)
	}

	incoming := filepath.Join(images, ".incoming")
	entries, _ := os.ReadDir(incoming)
	for _, e := range entries {
		if old(e) {
			remove(filepath.Join(incoming, e.Name()), "unfinished upload")
		}
	}

	products, _ := os.ReadDir(images)
	for _, p := range products {
		if !p.IsDir() || store.CheckProductName(p.Name()) != nil {
			continue
		}
		// A folder for a product the database doesn't have is someone else's doing: leave it.
		if _, err := store.ProductByName(ctx, s.db, p.Name()); err != nil {
			continue
		}
		dir := filepath.Join(images, p.Name())
		files, _ := os.ReadDir(dir)
		for _, f := range files {
			sha, ok := strings.CutSuffix(f.Name(), ".bin")
			if !ok || !store.ValidSHA256(sha) || !old(f) {
				continue
			}
			// Under the lock, so a publish of this image can't be placing it right now.
			s.images.Lock()
			known, err := store.ImageKnown(ctx, s.db, p.Name(), sha)
			if err != nil {
				s.log.Error("checking a stored image", "product", p.Name(), "sha256", sha, "error", err.Error())
			} else if !known {
				remove(filepath.Join(dir, f.Name()), "image not in the database")
			}
			s.images.Unlock()
		}
	}
}
