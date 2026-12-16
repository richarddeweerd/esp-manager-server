// Package images keeps the server's image files: each product's images and factory images at
// images/<product>/<sha256>.bin under the data folder, named by their content, and uploads being
// received in images/.incoming. It owns that layout and the lock that keeps a file from being
// removed while a release that uses it is stored.
package images

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	folder   = "images"
	incoming = ".incoming"
)

var (
	productName = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
	sha256Hex   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	fileName    = regexp.MustCompile(`^images/([a-z0-9-]{1,32})/([0-9a-f]{64})\.bin$`)
)

// Name is where an image is kept, relative to the data folder, with forward slashes: also its
// name in a backup.
func Name(product, sha string) string { return folder + "/" + product + "/" + sha + ".bin" }

// ParseName reads a Name back; ok is false for anything else.
func ParseName(name string) (product, sha string, ok bool) {
	m := fileName.FindStringSubmatch(name)
	if m == nil {
		return "", "", false
	}
	return m[1], m[2], true
}

// File is a received file, hashed and kept in a temporary file until it's placed or discarded.
type File struct {
	Temp   *os.File
	Size   int64
	SHA256 string
}

// Discard removes the temporary file, unless it was placed. A nil File is fine.
func (f *File) Discard() {
	if f != nil && f.Temp != nil {
		f.Temp.Close()
		os.Remove(f.Temp.Name())
		f.Temp = nil
	}
}

// ErrTooLarge is returned by Receive for a file over its limit.
var ErrTooLarge = errors.New("too large")

// Library is the images folder of one data folder. Lock it while a change to the database and
// the files that change goes with must not interleave with another: publishing, deleting a
// release, the sweep.
type Library struct {
	sync.Mutex
	dir string
}

// New returns the library under dataDir.
func New(dataDir string) *Library { return &Library{dir: dataDir} }

// Prepare makes the folder and removes the uploads that were being received when the server last
// stopped. Call it at start-up, before anything is received.
func (l *Library) Prepare() error {
	if err := os.MkdirAll(filepath.Join(l.dir, folder), 0o700); err != nil {
		return err
	}
	return os.RemoveAll(filepath.Join(l.dir, folder, incoming))
}

func (l *Library) path(product, sha string) string {
	return filepath.Join(l.dir, filepath.FromSlash(Name(product, sha)))
}

// Receive writes r to a temporary file while hashing it. Over limit bytes is ErrTooLarge; an
// error reading r is returned as it is. The file comes back with an error too, so the caller's
// Discard removes it.
func (l *Library) Receive(r io.Reader, limit int64) (*File, error) {
	dir := filepath.Join(l.dir, folder, incoming)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	var rnd [8]byte
	rand.Read(rnd[:])
	tmp, err := os.OpenFile(filepath.Join(dir, hex.EncodeToString(rnd[:])), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	f := &File{Temp: tmp}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(r, limit+1))
	if err != nil {
		return f, err
	}
	if n > limit {
		return f, ErrTooLarge
	}
	f.Size, f.SHA256 = n, hex.EncodeToString(h.Sum(nil))
	return f, tmp.Sync()
}

// Place keeps the received file f as the product's image with that SHA-256. A file with that
// name is already the same bytes, so it's kept. With a nil f the file must be there already.
// Hold the lock.
func (l *Library) Place(product, sha string, f *File) error {
	target := l.path(product, sha)
	if f == nil {
		if _, err := os.Stat(target); err != nil {
			return fmt.Errorf("image %s/%s is in the database but not on disk: %w", product, sha, err)
		}
		return nil
	}
	if _, err := os.Stat(target); err == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return err
	}
	if err := os.Rename(f.Temp.Name(), target); err != nil {
		return err
	}
	f.Temp.Close()
	f.Temp = nil
	if d, err := os.Open(filepath.Dir(target)); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

// Remove removes the product's image with that SHA-256. Hold the lock.
func (l *Library) Remove(product, sha string) error { return os.Remove(l.path(product, sha)) }

// Open opens the product's image with that SHA-256 for reading. It must have size bytes: a file
// cut short or replaced on disk is an error, not something to send.
func (l *Library) Open(product, sha string, size int64) (*os.File, error) {
	f, err := os.Open(l.path(product, sha))
	if err != nil {
		return nil, fmt.Errorf("image %s/%s is in the database but not on disk: %w", product, sha, err)
	}
	if st, err := f.Stat(); err != nil || st.Size() != size {
		f.Close()
		return nil, fmt.Errorf("image %s/%s on disk doesn't have its %d bytes", product, sha, size)
	}
	return f, nil
}

// Use is what the database says about a file in the folder.
type Use int

const (
	// Unused files can go.
	Unused Use = iota
	// Used files are an image or factory image of a release.
	Used
	// UnknownProduct files belong to a product the database doesn't have: someone else's doing,
	// so they stay.
	UnknownProduct
)

// SweepAfter is how old a file must be before the sweep removes it, so it never touches an
// upload in progress.
const SweepAfter = time.Hour

// Sweep removes files nothing refers to: temporary uploads left by a crash, and images the
// database doesn't know because a publish failed after placing them. use says what the database
// knows of a product's image; it's asked with the lock held, so a publish can't be placing that
// image meanwhile.
func (l *Library) Sweep(ctx context.Context, now time.Time, use func(ctx context.Context, product, sha string) (Use, error), log *slog.Logger) {
	root := filepath.Join(l.dir, folder)
	old := func(e os.DirEntry) bool {
		info, err := e.Info()
		return err == nil && info.Mode().IsRegular() && now.Sub(info.ModTime()) > SweepAfter
	}
	remove := func(file, why string) {
		if err := os.Remove(file); err != nil {
			log.Error("removing a left-over file", "file", file, "error", err.Error())
			return
		}
		log.Info("removed a left-over file", "file", file, "reason", why)
	}

	entries, _ := os.ReadDir(filepath.Join(root, incoming))
	for _, e := range entries {
		if old(e) {
			remove(filepath.Join(root, incoming, e.Name()), "unfinished upload")
		}
	}

	products, _ := os.ReadDir(root)
	for _, p := range products {
		if !p.IsDir() || !productName.MatchString(p.Name()) {
			continue
		}
		files, _ := os.ReadDir(filepath.Join(root, p.Name()))
		for _, f := range files {
			sha, ok := strings.CutSuffix(f.Name(), ".bin")
			if !ok || !sha256Hex.MatchString(sha) || !old(f) {
				continue
			}
			l.Lock()
			u, err := use(ctx, p.Name(), sha)
			switch {
			case err != nil:
				log.Error("checking a stored image", "product", p.Name(), "sha256", sha, "error", err.Error())
			case u == Unused:
				remove(l.path(p.Name(), sha), "image not in the database")
			}
			l.Unlock()
			if u == UnknownProduct {
				break
			}
		}
	}
}
