package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/richarddeweerd/esp-manager-server/internal/store"
)

var ctx = context.Background()

// dataDir makes a data folder with two products and three releases, two of which share an image,
// and one of which has a factory image.
func dataDir(t *testing.T) (string, *sql.DB, map[string][]byte) {
	t.Helper()
	dir := t.TempDir()
	db, err := store.Open(ctx, filepath.Join(dir, "server.db"), "wal")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	pem, err := os.ReadFile(filepath.Join("..", "manifest", "testdata", "public.pem"))
	if err != nil {
		t.Fatal(err)
	}
	images := map[string][]byte{}
	for _, r := range []struct{ product, channel, version, image, factory string }{
		{"thermostat", "beta", "1.1.0", "image b", ""},
		{"thermostat", "stable", "1.1.0", "image b", ""},
		{"heater", "stable", "2.0.0", "image h", "bootloader, partitions and image h"},
	} {
		p, err := store.ProductByName(ctx, db, r.product)
		if errors.Is(err, store.ErrNotFound) {
			p, err = store.CreateProduct(ctx, db, r.product, string(pem), 0, "test")
		}
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(r.image))
		sha := hex.EncodeToString(sum[:])
		images[r.product+"/"+sha] = []byte(r.image)
		m := fmt.Sprintf(`{"version":"%s","url":"x.bin","size":%d,"sha256":"%s"}`, r.version, len(r.image), sha)
		rel := store.NewRelease{Product: p, Channel: r.channel, Version: r.version,
			SHA256: sha, Size: int64(len(r.image)), Manifest: m, UploadedBy: "test"}
		var factorySHA string
		if r.factory != "" {
			fsum := sha256.Sum256([]byte(r.factory))
			factorySHA = hex.EncodeToString(fsum[:])
			images[r.product+"/"+factorySHA] = []byte(r.factory)
			rel.Factory = &store.FactoryImage{AppSHA256: sha, SHA256: factorySHA, Size: int64(len(r.factory)),
				Chip: "ESP32-S3", ChipID: 9, FlashSize: 8 << 20}
		}
		if _, err := store.Publish(ctx, db, rel, func() error {
			d := filepath.Join(dir, "images", r.product)
			os.MkdirAll(d, 0o700)
			if factorySHA != "" {
				if err := os.WriteFile(filepath.Join(d, factorySHA+".bin"), []byte(r.factory), 0o600); err != nil {
					return err
				}
			}
			return os.WriteFile(filepath.Join(d, sha+".bin"), []byte(r.image), 0o600)
		}); err != nil {
			t.Fatal(err)
		}
	}
	return dir, db, images
}

func TestBackupAndRestore(t *testing.T) {
	dir, db, images := dataDir(t)
	os.WriteFile(filepath.Join(dir, "images", "thermostat", "stray.txt"), []byte("not ours"), 0o600)
	var buf bytes.Buffer
	sum, err := Write(ctx, db, dir, &buf)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Products != 2 || sum.Images != 3 {
		t.Errorf("backed up %+v", sum)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".backup-*")); len(left) != 0 {
		t.Errorf("the snapshot was left behind: %v", left)
	}

	target := t.TempDir()
	got, err := Restore(ctx, bytes.NewReader(buf.Bytes()), target, "delete")
	if err != nil {
		t.Fatal(err)
	}
	if got.Products != 2 || got.Images != 3 {
		t.Errorf("restored %+v", got)
	}
	for name, want := range images {
		product, sha, _ := strings.Cut(name, "/")
		b, err := os.ReadFile(filepath.Join(target, "images", product, sha+".bin"))
		if err != nil || !bytes.Equal(b, want) {
			t.Errorf("image %s: %q %v", name, b, err)
		}
	}
	if _, err := os.Stat(filepath.Join(target, "images", "thermostat", "stray.txt")); err == nil {
		t.Error("a file that isn't an image came along")
	}
	restored, err := store.Open(ctx, filepath.Join(target, "server.db"), "delete")
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	p, err := store.ProductByName(ctx, restored, "thermostat")
	if err != nil {
		t.Fatal(err)
	}
	if cur, err := store.ServedRelease(ctx, restored, p.ID, "stable"); err != nil || cur.Version != "1.1.0" {
		t.Errorf("stable after restoring: %+v %v", cur, err)
	}

	// A restore that failed halfway, after writing an image, can be tried again.
	again := t.TempDir()
	var first []string
	for name, b := range images {
		first = []string{"images/" + name + ".bin", string(b)}
		break
	}
	broken := archive(t, append(first, "images/heater/"+strings.Repeat("0", 64)+".bin", "wrong")...)
	if _, err := Restore(ctx, bytes.NewReader(broken), again, "delete"); err == nil {
		t.Fatal("a backup with a wrong image restored")
	}
	if _, err := Restore(ctx, bytes.NewReader(buf.Bytes()), again, "delete"); err != nil {
		t.Errorf("trying again after a failed restore: %v", err)
	}

	// Not over an existing database.
	if _, err := Restore(ctx, bytes.NewReader(buf.Bytes()), target, "delete"); !errors.Is(err, ErrNotEmpty) {
		t.Errorf("restoring over a database: %v", err)
	}
}

func TestBackupFailsWhenAnImageIsMissing(t *testing.T) {
	dir, db, images := dataDir(t)
	for name := range images {
		product, sha, _ := strings.Cut(name, "/")
		os.Remove(filepath.Join(dir, "images", product, sha+".bin"))
		break
	}
	if _, err := Write(ctx, db, dir, io.Discard); err == nil {
		t.Error("a backup without one of the images worked")
	}
}

// archive builds a .tar.gz from name/content pairs; a name ending in "@link" is a symlink.
func archive(t *testing.T, files ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for i := 0; i+1 < len(files); i += 2 {
		name, content := files[i], files[i+1]
		if n, ok := strings.CutSuffix(name, "@link"); ok {
			tw.WriteHeader(&tar.Header{Name: n, Typeflag: tar.TypeSymlink, Linkname: content})
			continue
		}
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(content)), Typeflag: tar.TypeReg})
		tw.Write([]byte(content))
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func TestRestoreRefusesWhatIsntABackup(t *testing.T) {
	dir, db, images := dataDir(t)
	var good bytes.Buffer
	if _, err := Write(ctx, db, dir, &good); err != nil {
		t.Fatal(err)
	}
	// The real database, to put in made-up archives.
	var dbBytes []byte
	tr := tar.NewReader(mustGunzip(t, good.Bytes()))
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		if h.Name == "server.db" {
			dbBytes, _ = io.ReadAll(tr)
		}
	}
	var imageFiles []string
	for name, b := range images {
		imageFiles = append(imageFiles, "images/"+name+".bin", string(b))
	}
	wrongSHA := strings.Repeat("0", 64)

	for name, data := range map[string][]byte{
		"not gzip":        []byte("hello"),
		"no database":     archive(t, imageFiles...),
		"a path outside":  archive(t, append([]string{"server.db", string(dbBytes), "../evil", "x"}, imageFiles...)...),
		"an absolute one": archive(t, append([]string{"server.db", string(dbBytes), "/etc/evil", "x"}, imageFiles...)...),
		"a symlink":       archive(t, "server.db", string(dbBytes), "images/thermostat/"+wrongSHA+".bin@link", "/etc/passwd"),
		"a stray file":    archive(t, append([]string{"server.db", string(dbBytes), "notes.txt", "x"}, imageFiles...)...),
		"a wrong image":   archive(t, "server.db", string(dbBytes), "images/thermostat/"+wrongSHA+".bin", "not that"),
		"missing images":  archive(t, "server.db", string(dbBytes)),
		"not a database":  archive(t, "server.db", "hello, not SQLite"),
	} {
		target := t.TempDir()
		if _, err := Restore(ctx, bytes.NewReader(data), target, "delete"); err == nil {
			t.Errorf("%s: restored", name)
		}
		if _, err := os.Stat(filepath.Join(target, "server.db")); err == nil {
			t.Errorf("%s: a server.db was left in place", name)
		}
		if _, err := os.Stat(filepath.Join(filepath.Dir(target), "evil")); err == nil {
			t.Errorf("%s: wrote outside the data folder", name)
		}
	}
}

func mustGunzip(t *testing.T, b []byte) io.Reader {
	t.Helper()
	r, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	return r
}
