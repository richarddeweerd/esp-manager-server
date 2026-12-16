package images

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func shaOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestNames(t *testing.T) {
	sha := shaOf("x")
	if n := Name("lamp-r1", sha); n != "images/lamp-r1/"+sha+".bin" {
		t.Errorf("Name %q", n)
	}
	if p, s, ok := ParseName(Name("lamp-r1", sha)); !ok || p != "lamp-r1" || s != sha {
		t.Errorf("ParseName: %q %q %v", p, s, ok)
	}
	for _, bad := range []string{"server.db", "images/Lamp/" + sha + ".bin", "images/lamp/abc.bin", "images/.incoming/x"} {
		if _, _, ok := ParseName(bad); ok {
			t.Errorf("ParseName(%q) took it", bad)
		}
	}
}

func TestReceivePlaceOpenRemove(t *testing.T) {
	l := New(t.TempDir())
	if err := l.Prepare(); err != nil {
		t.Fatal(err)
	}
	if f, err := l.Receive(strings.NewReader("too long"), 3); !errors.Is(err, ErrTooLarge) {
		t.Errorf("over the limit: %v", err)
	} else {
		f.Discard()
	}
	f, err := l.Receive(strings.NewReader("image"), 5)
	if err != nil || f.Size != 5 || f.SHA256 != shaOf("image") {
		t.Fatalf("Receive: %+v %v", f, err)
	}
	sha := f.SHA256
	if err := l.Place("lamp", sha, nil); err == nil {
		t.Error("placing nothing where nothing is")
	}
	l.Lock()
	err = l.Place("lamp", sha, f)
	l.Unlock()
	if err != nil || f.Temp != nil {
		t.Fatalf("Place: %v", err)
	}
	if err := l.Place("lamp", sha, nil); err != nil {
		t.Errorf("the placed image isn't there: %v", err)
	}
	// The same image again: the file stays, the upload is discarded by its owner.
	again, _ := l.Receive(strings.NewReader("image"), 5)
	if err := l.Place("lamp", sha, again); err != nil || again.Temp == nil {
		t.Errorf("placing it twice: %v", err)
	}
	again.Discard()

	r, err := l.Open("lamp", sha, 5)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r)
	r.Close()
	if string(b) != "image" {
		t.Errorf("read %q", b)
	}
	if _, err := l.Open("lamp", sha, 6); err == nil {
		t.Error("a file of the wrong size was opened")
	}
	if err := l.Remove("lamp", sha); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Open("lamp", sha, 5); err == nil {
		t.Error("opened a removed image")
	}
	if entries, _ := os.ReadDir(filepath.Join(l.dir, folder, incoming)); len(entries) != 0 {
		t.Errorf("left %d temporary files", len(entries))
	}
}

func TestSweep(t *testing.T) {
	l := New(t.TempDir())
	l.Prepare()
	now := time.Now()
	write := func(name string, age time.Duration) string {
		file := filepath.Join(l.dir, filepath.FromSlash(name))
		os.MkdirAll(filepath.Dir(file), 0o700)
		os.WriteFile(file, []byte("x"), 0o600)
		os.Chtimes(file, now.Add(-age), now.Add(-age))
		return file
	}
	oldUpload := write("images/.incoming/abc", 2*time.Hour)
	newUpload := write("images/.incoming/def", time.Minute)
	used := write(Name("lamp", shaOf("used")), 2*time.Hour)
	unused := write(Name("lamp", shaOf("unused")), 2*time.Hour)
	young := write(Name("lamp", shaOf("young")), time.Minute)
	foreign := write(Name("other", shaOf("x")), 2*time.Hour)
	odd := write("images/lamp/notes.txt", 2*time.Hour)

	var logs bytes.Buffer
	asked := 0
	l.Sweep(context.Background(), now, func(_ context.Context, product, sha string) (Use, error) {
		asked++
		if l.TryLock() {
			t.Error("asked without the lock held")
			l.Unlock()
		}
		switch {
		case product == "other":
			return UnknownProduct, nil
		case sha == shaOf("used"):
			return Used, nil
		}
		return Unused, nil
	}, slog.New(slog.NewTextHandler(&logs, nil)))

	for file, want := range map[string]bool{oldUpload: false, newUpload: true, used: true, unused: false,
		young: true, foreign: true, odd: true} {
		if _, err := os.Stat(file); (err == nil) != want {
			t.Errorf("%s: kept %v, want %v", file, err == nil, want)
		}
	}
	if asked != 3 || !strings.Contains(logs.String(), "image not in the database") {
		t.Errorf("asked %d times; log: %s", asked, logs.String())
	}
}
