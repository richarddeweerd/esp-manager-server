// Package backup writes the server's data to one .tar.gz while it runs, and restores it into an
// empty data folder.
//
// A backup holds server.db, a consistent snapshot taken with VACUUM INTO, and the images and
// factory images that snapshot refers to, at images/<product>/<sha256>.bin. Images never change once stored, so
// copying them while the server runs is safe; one deleted during the copy is a failure, and
// running the backup again fixes it.
package backup

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/richarddeweerd/esp-manager-server/internal/store"
)

const dbName = "server.db"

var imageName = regexp.MustCompile(`^images/([a-z0-9-]{1,32})/([0-9a-f]{64})\.bin$`)

// Summary says what a backup or restore held.
type Summary struct {
	Products int
	Images   int
	Bytes    int64
}

// Write writes a backup of db and the images under dataDir to w.
func Write(ctx context.Context, db *sql.DB, dataDir string, w io.Writer) (*Summary, error) {
	var rnd [8]byte
	rand.Read(rnd[:])
	snapshot := filepath.Join(dataDir, ".backup-"+hex.EncodeToString(rnd[:])+".db")
	defer os.Remove(snapshot)
	if _, err := db.ExecContext(ctx, `VACUUM INTO ?`, snapshot); err != nil {
		return nil, fmt.Errorf("taking a snapshot of the database: %w", err)
	}

	images, products, err := imagesIn(ctx, snapshot)
	if err != nil {
		return nil, err
	}

	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	sum := &Summary{Products: products}
	now := time.Now()
	add := func(name, file string) error {
		f, err := os.Open(file)
		if err != nil {
			return err
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil {
			return err
		}
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: st.Size(), ModTime: now,
			Typeflag: tar.TypeReg, Format: tar.FormatPAX}); err != nil {
			return err
		}
		n, err := io.Copy(tw, f)
		sum.Bytes += n
		return err
	}
	if err := add(dbName, snapshot); err != nil {
		return nil, err
	}
	for _, name := range images {
		if err := add(name, filepath.Join(dataDir, filepath.FromSlash(name))); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		sum.Images++
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return sum, gz.Close()
}

// imagesIn lists the images a database file refers to, as names in the backup, and counts its
// products.
func imagesIn(ctx context.Context, file string) ([]string, int, error) {
	db, err := sql.Open("sqlite", "file:"+file+"?mode=ro")
	if err != nil {
		return nil, 0, err
	}
	defer db.Close()
	var products int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM products`).Scan(&products); err != nil {
		return nil, 0, err
	}
	rows, err := db.QueryContext(ctx, `SELECT p.name, i.sha256 FROM images i JOIN products p ON p.id = i.product_id
		UNION SELECT p.name, f.sha256 FROM factory_images f JOIN products p ON p.id = f.product_id
		ORDER BY 1, 2`)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var product, sha string
		if err := rows.Scan(&product, &sha); err != nil {
			return nil, 0, err
		}
		out = append(out, "images/"+product+"/"+sha+".bin")
	}
	return out, products, rows.Err()
}

// ErrNotEmpty is returned when restoring into a data folder that has a database already.
var ErrNotEmpty = errors.New("the data folder has a server.db already; restore into an empty one")

// Restore unpacks a backup into dataDir, which must have no database yet. Only server.db and
// images/<product>/<sha256>.bin are taken, each image is checked against its SHA-256, and the
// database must open with every image it refers to present. A restore that fails removes what it
// wrote, so it can simply be tried again.
func Restore(ctx context.Context, r io.Reader, dataDir, journalMode string) (sum *Summary, err error) {
	target := filepath.Join(dataDir, dbName)
	if _, err := os.Stat(target); err == nil {
		return nil, ErrNotEmpty
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "images"), 0o700); err != nil {
		return nil, err
	}
	var written []string
	defer func() {
		if err != nil {
			for _, f := range written {
				os.Remove(f)
			}
		}
	}()
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("not a backup (.tar.gz): %w", err)
	}
	tr := tar.NewReader(gz)
	sum = &Summary{}
	incoming := target + ".restoring"
	defer os.Remove(incoming)
	haveDB := false
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("reading the backup: %w", err)
		}
		if h.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("the backup holds %s, which isn't a plain file", h.Name)
		}
		switch m := imageName.FindStringSubmatch(h.Name); {
		case h.Name == dbName && !haveDB:
			if err := writeFile(incoming, tr, ""); err != nil {
				return nil, err
			}
			haveDB = true
		case m != nil:
			dir := filepath.Join(dataDir, "images", m[1])
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return nil, err
			}
			file := filepath.Join(dir, m[2]+".bin")
			if err := writeFile(file, tr, m[2]); err != nil {
				return nil, fmt.Errorf("%s: %w", h.Name, err)
			}
			written = append(written, file)
			sum.Images++
		default:
			return nil, fmt.Errorf("the backup holds %s, which isn't part of a backup", h.Name)
		}
		sum.Bytes += h.Size
	}
	if !haveDB {
		return nil, errors.New("the backup has no server.db")
	}

	// Open it before it's in place: it must be a database this version can use.
	db, err := store.Open(ctx, incoming, journalMode)
	if err != nil {
		return nil, fmt.Errorf("the backup's database: %w", err)
	}
	images, products, err := imagesIn(ctx, incoming)
	db.Close()
	if err != nil {
		return nil, err
	}
	for _, name := range images {
		if _, err := os.Stat(filepath.Join(dataDir, filepath.FromSlash(name))); err != nil {
			return nil, fmt.Errorf("the database refers to %s, which the backup lacks", name)
		}
	}
	sum.Products = products
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		os.Remove(incoming + suffix)
	}
	return sum, os.Rename(incoming, target)
}

// writeFile writes r to file; when sha isn't empty, the bytes must have that SHA-256.
func writeFile(file string, r io.Reader, sha string) error {
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(f, h), r)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && sha != "" && hex.EncodeToString(h.Sum(nil)) != sha {
		err = errors.New("its contents don't match its SHA-256")
	}
	if err != nil {
		os.Remove(file)
	}
	return err
}
