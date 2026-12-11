// Package factory reads a factory image: the whole flash of an empty ESP32 device, written at
// address 0. It holds the second-stage bootloader, the partition table at 0x8000 and the app image
// in the partition the bootloader starts when the OTA data is empty, which is how
// pioarduino's firmware.factory.bin and esptool's merge-bin lay it out.
//
// The server never runs or changes a factory image. It checks that the image is laid out that way
// and that its app is exactly a release's signed image, so the image an admin flashes onto a new
// device is the one devices are updated with.
package factory

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
)

// Image is what a factory image says about itself.
type Image struct {
	// ChipID is the image header's chip id; Chip is its name, as esptool writes it.
	ChipID int
	Chip   string
	// FlashSize is the flash size in bytes the bootloader's header asks for.
	FlashSize int64
	// BootloaderOffset is where the bootloader starts: 0x1000 on the ESP32 and ESP32-S2, 0x2000 on
	// the ESP32-P4, 0 on the others.
	BootloaderOffset int64
	// AppOffset and AppPartitionSize are the partition the bootloader starts first: factory when
	// there is one, otherwise ota_0.
	AppOffset        int64
	AppPartitionSize int64
	AppPartition     string
}

// PartitionTableOffset is where the partition table must be. ESP-IDF lets a project move it
// (CONFIG_PARTITION_TABLE_OFFSET); Arduino-ESP32 and pioarduino keep the default.
const PartitionTableOffset = 0x8000

const (
	partitionTableSize = 0xC00
	imageMagic         = 0xE9
	headerSize         = 24
)

// chips are the chip ids in an image's extended header, by esptool's names, with the offset each
// chip's ROM loads the bootloader from.
var chips = map[int]struct {
	name   string
	offset int64
}{
	0:  {"ESP32", 0x1000},
	2:  {"ESP32-S2", 0x1000},
	5:  {"ESP32-C3", 0},
	9:  {"ESP32-S3", 0},
	12: {"ESP32-C2", 0},
	13: {"ESP32-C6", 0},
	16: {"ESP32-H2", 0},
	18: {"ESP32-P4", 0x2000},
	20: {"ESP32-C61", 0},
	23: {"ESP32-C5", 0},
}

// ChipName returns esptool's name for an image chip id, or "" for one this package doesn't know.
func ChipName(id int) string { return chips[id].name }

// flashSizes are the header's flash size codes, the high nibble of its fourth byte.
var flashSizes = map[byte]int64{0: 1 << 20, 1: 2 << 20, 2: 4 << 20, 3: 8 << 20, 4: 16 << 20, 5: 32 << 20,
	6: 64 << 20, 7: 128 << 20}

// Problem is why a file isn't a usable factory image, in words for the person who uploaded it.
type Problem struct{ msg string }

func (p *Problem) Error() string { return p.msg }

func problem(format string, args ...any) error { return &Problem{msg: fmt.Sprintf(format, args...)} }

// Read checks the layout of the factory image in r, size bytes long.
func Read(r io.ReaderAt, size int64) (*Image, error) {
	img := &Image{BootloaderOffset: -1}
	var head [headerSize]byte
	for _, off := range []int64{0, 0x1000, 0x2000} {
		if size < off+headerSize {
			break
		}
		if _, err := r.ReadAt(head[:], off); err != nil {
			return nil, err
		}
		if head[0] == imageMagic {
			img.BootloaderOffset = off
			break
		}
		if !allFF(head[:]) {
			break
		}
	}
	if img.BootloaderOffset < 0 {
		return nil, problem("it doesn't start with a bootloader: a factory image is the whole flash from address 0, such as pioarduino's firmware.factory.bin, not the app image")
	}
	img.ChipID = int(binary.LittleEndian.Uint16(head[12:14]))
	chip, ok := chips[img.ChipID]
	if !ok {
		return nil, problem("its bootloader is for chip id %d, which this server doesn't know", img.ChipID)
	}
	img.Chip = chip.name
	if chip.offset != img.BootloaderOffset {
		return nil, problem("its bootloader starts at 0x%x, but an %s loads it from 0x%x", img.BootloaderOffset, chip.name, chip.offset)
	}
	flash, ok := flashSizes[head[3]>>4]
	if !ok {
		return nil, problem("its bootloader's header has an unknown flash size (0x%x)", head[3]>>4)
	}
	img.FlashSize = flash
	if size > flash {
		return nil, problem("it's %d bytes, more than the %d MB of flash its bootloader is built for", size, flash>>20)
	}

	if size < PartitionTableOffset+partitionTableSize {
		return nil, problem("it ends before the partition table at 0x%x", PartitionTableOffset)
	}
	table := make([]byte, partitionTableSize)
	if _, err := r.ReadAt(table, PartitionTableOffset); err != nil {
		return nil, err
	}
	var factory, ota0 *partition
	for i := 0; i+32 <= len(table); i += 32 {
		e := table[i : i+32]
		if e[0] == 0xEB && e[1] == 0xEB {
			if !bytes.Equal(e[16:32], md5Of(table[:i])) {
				return nil, problem("its partition table's checksum doesn't match the table")
			}
			continue
		}
		if e[0] == 0xFF && e[1] == 0xFF {
			break
		}
		if e[0] != 0xAA || e[1] != 0x50 {
			if i == 0 {
				return nil, problem("there's no partition table at 0x%x", PartitionTableOffset)
			}
			return nil, problem("entry %d of its partition table is damaged", i/32+1)
		}
		p := &partition{kind: e[2], subtype: e[3], offset: int64(binary.LittleEndian.Uint32(e[4:8])),
			size: int64(binary.LittleEndian.Uint32(e[8:12])), label: string(bytes.TrimRight(e[12:28], "\x00"))}
		if p.offset+p.size > flash {
			return nil, problem("partition %s ends past the %d MB of flash its bootloader is built for", p.label, flash>>20)
		}
		if p.kind == 0 && p.subtype == 0x00 && factory == nil {
			factory = p
		}
		if p.kind == 0 && p.subtype == 0x10 && ota0 == nil {
			ota0 = p
		}
	}
	app := factory
	if app == nil {
		app = ota0
	}
	if app == nil {
		return nil, problem("its partition table has no factory or ota_0 app partition")
	}
	if app.offset < PartitionTableOffset+0x1000 {
		return nil, problem("its app partition %s starts at 0x%x, inside the bootloader or partition table", app.label, app.offset)
	}
	img.AppOffset, img.AppPartitionSize, img.AppPartition = app.offset, app.size, app.label
	return img, nil
}

// CheckApp checks that the image holds exactly the app image with that size and SHA-256 at the
// start of its app partition, built for the same chip as its bootloader.
func (img *Image) CheckApp(r io.ReaderAt, size int64, appSize uint64, appSHA256 string) error {
	if int64(appSize) > img.AppPartitionSize {
		return problem("the release's image is %d bytes; partition %s holds %d", appSize, img.AppPartition, img.AppPartitionSize)
	}
	if img.AppOffset+int64(appSize) > size {
		return problem("it ends before the end of the release's image, which would start at 0x%x in partition %s", img.AppOffset, img.AppPartition)
	}
	var head [headerSize]byte
	if _, err := r.ReadAt(head[:], img.AppOffset); err != nil {
		return err
	}
	if head[0] != imageMagic {
		return problem("partition %s at 0x%x doesn't hold an app image", img.AppPartition, img.AppOffset)
	}
	if id := int(binary.LittleEndian.Uint16(head[12:14])); id != img.ChipID {
		return problem("its bootloader is for an %s, but its app is for chip id %d", img.Chip, id)
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(r, img.AppOffset, int64(appSize))); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != appSHA256 {
		return problem("the app in partition %s isn't the release's image (SHA-256 %s, the Manifest says %s): upload the firmware.factory.bin from the same build as the image", img.AppPartition, got, appSHA256)
	}
	return nil
}

type partition struct {
	kind, subtype byte
	offset, size  int64
	label         string
}

func md5Of(b []byte) []byte {
	sum := md5.Sum(b)
	return sum[:]
}

func allFF(b []byte) bool {
	for _, c := range b {
		if c != 0xFF {
			return false
		}
	}
	return true
}
