package factory

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"
)

// build puts a real head and app from testdata together as firmware.factory.bin does: the app at
// 0x10000, where the partition table's first app partition starts.
func build(t *testing.T, chip string) (image, app []byte) {
	t.Helper()
	head, err := os.ReadFile("testdata/head-" + chip + ".bin")
	if err != nil {
		t.Fatal(err)
	}
	app, err = os.ReadFile("testdata/app-" + chip + ".bin")
	if err != nil {
		t.Fatal(err)
	}
	return append(bytes.Clone(head), app...), app
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func read(t *testing.T, image []byte) (*Image, error) {
	t.Helper()
	return Read(bytes.NewReader(image), int64(len(image)))
}

func TestRealFactoryImagesAreRead(t *testing.T) {
	for _, c := range []struct {
		chip, name string
		id         int
		bootloader int64
		flash      int64
	}{
		{"esp32", "ESP32", 0, 0x1000, 4 << 20},
		{"esp32s3", "ESP32-S3", 9, 0, 8 << 20},
		{"esp32c3", "ESP32-C3", 5, 0, 4 << 20},
	} {
		t.Run(c.chip, func(t *testing.T) {
			image, app := build(t, c.chip)
			img, err := read(t, image)
			if err != nil {
				t.Fatal(err)
			}
			if img.Chip != c.name || img.ChipID != c.id || img.BootloaderOffset != c.bootloader || img.FlashSize != c.flash ||
				img.AppOffset != 0x10000 || img.AppPartition != "app0" {
				t.Errorf("%+v", img)
			}
			if err := img.CheckApp(bytes.NewReader(image), int64(len(image)), uint64(len(app)), sha(app)); err != nil {
				t.Error(err)
			}
		})
	}
}

func wantProblem(t *testing.T, err error, words string) {
	t.Helper()
	var p *Problem
	if !errors.As(err, &p) {
		t.Fatalf("got %v, want a Problem", err)
	}
	if !strings.Contains(p.Error(), words) {
		t.Errorf("%q doesn't say %q", p.Error(), words)
	}
}

func TestAnAppImageIsNotAFactoryImage(t *testing.T) {
	_, app := build(t, "esp32s3")
	// An S3 app starts with the image magic too, but its chip and layout aren't a factory image's.
	_, err := read(t, append(bytes.Clone(app), make([]byte, 0x10000)...))
	if err == nil {
		t.Fatal("an app image was read as a factory image")
	}
	_, err = read(t, bytes.Repeat([]byte{0x42}, 0x10000))
	wantProblem(t, err, "doesn't start with a bootloader")
}

func TestTheBootloaderMustBeWhereTheChipLoadsIt(t *testing.T) {
	image, _ := build(t, "esp32")
	// The ESP32's bootloader moved to 0: its ROM wouldn't find it.
	moved := append(bytes.Clone(image[0x1000:0x2000]), image[0x1000:]...)
	_, err := read(t, moved)
	wantProblem(t, err, "loads it from 0x1000")

	s3, _ := build(t, "esp32s3")
	s3[12] = 77
	_, err = read(t, s3)
	wantProblem(t, err, "chip id 77")
}

func TestTheImageMustFitTheFlash(t *testing.T) {
	image, _ := build(t, "esp32c3")
	_, err := read(t, append(image, make([]byte, 4<<20)...))
	wantProblem(t, err, "more than the 4 MB")
}

func TestThePartitionTableIsChecked(t *testing.T) {
	image, _ := build(t, "esp32c3")
	short := image[:0x8100]
	_, err := read(t, short)
	wantProblem(t, err, "ends before the partition table")

	none := bytes.Clone(image)
	copy(none[0x8000:0x8020], bytes.Repeat([]byte{0x11}, 32))
	_, err = read(t, none)
	wantProblem(t, err, "no partition table")

	// A changed entry no longer matches the table's MD5 entry.
	changed := bytes.Clone(image)
	changed[0x8000+16] ^= 1
	_, err = read(t, changed)
	wantProblem(t, err, "checksum")
}

// rewrite replaces the table's entries with these 32-byte ones, and its MD5 entry with theirs.
func rewrite(image []byte, entries ...[]byte) []byte {
	out := bytes.Clone(image)
	table := out[0x8000 : 0x8000+0xC00]
	for i := range table {
		table[i] = 0xFF
	}
	var all []byte
	for _, e := range entries {
		all = append(all, e...)
	}
	copy(table, all)
	sum := md5.Sum(all)
	md5Entry := append([]byte{0xEB, 0xEB}, bytes.Repeat([]byte{0xFF}, 14)...)
	copy(table[len(all):], append(md5Entry, sum[:]...))
	return out
}

func entry(kind, subtype byte, offset, size uint32, label string) []byte {
	e := make([]byte, 32)
	e[0], e[1], e[2], e[3] = 0xAA, 0x50, kind, subtype
	for i := 0; i < 4; i++ {
		e[4+i] = byte(offset >> (8 * i))
		e[8+i] = byte(size >> (8 * i))
	}
	copy(e[12:28], label)
	return e
}

func TestTheAppPartitionIsFactoryOrOta0(t *testing.T) {
	image, app := build(t, "esp32c3")
	// A factory partition is started before ota_0, wherever they are in the table.
	withFactory := rewrite(image, entry(1, 2, 0x9000, 0x5000, "nvs"), entry(0, 0x10, 0x110000, 0x100000, "ota_0"),
		entry(0, 0x00, 0x10000, 0x100000, "factory"))
	img, err := read(t, withFactory)
	if err != nil {
		t.Fatal(err)
	}
	if img.AppPartition != "factory" || img.AppOffset != 0x10000 || img.AppPartitionSize != 0x100000 {
		t.Errorf("%+v", img)
	}
	if err := img.CheckApp(bytes.NewReader(withFactory), int64(len(withFactory)), uint64(len(app)), sha(app)); err != nil {
		t.Error(err)
	}

	_, err = read(t, rewrite(image, entry(1, 2, 0x9000, 0x5000, "nvs"), entry(0, 0x11, 0x10000, 0x100000, "ota_1")))
	wantProblem(t, err, "no factory or ota_0")

	_, err = read(t, rewrite(image, entry(0, 0x10, 0x10000, 0x400000, "ota_0")))
	wantProblem(t, err, "ends past the 4 MB")

	_, err = read(t, rewrite(image, entry(0, 0x10, 0x8000, 0x100000, "ota_0")))
	wantProblem(t, err, "inside the bootloader or partition table")
}

func TestTheAppMustBeTheReleasesImage(t *testing.T) {
	image, app := build(t, "esp32s3")
	img, err := read(t, image)
	if err != nil {
		t.Fatal(err)
	}
	check := func(image []byte, size int, sum string) error {
		return img.CheckApp(bytes.NewReader(image), int64(len(image)), uint64(size), sum)
	}

	other := bytes.Clone(app)
	other[100] ^= 1
	wantProblem(t, check(image, len(app), sha(other)), "isn't the release's image")
	wantProblem(t, check(image, len(app)+1, sha(app)), "ends before the end of the release's image")
	wantProblem(t, check(image, 0x400000, sha(app)), "partition app0 holds")

	noApp := bytes.Clone(image)
	noApp[0x10000] = 0
	wantProblem(t, check(noApp, len(app), sha(app)), "doesn't hold an app image")

	// The app of another chip, behind an S3 bootloader.
	c3app, err := os.ReadFile("testdata/app-esp32c3.bin")
	if err != nil {
		t.Fatal(err)
	}
	mixed := append(bytes.Clone(image[:0x10000]), c3app...)
	wantProblem(t, check(mixed, len(c3app), sha(c3app)), "its app is for chip id 5")
}
