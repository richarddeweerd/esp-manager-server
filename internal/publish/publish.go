// Package publish publishes a Release: it runs every check on an upload, in a fixed order with
// one error code each, places its files and makes it its channel's current release. The upload
// API and the admin interface's upload form only read the form and answer with the outcome.
package publish

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"

	"github.com/richarddeweerd/esp-manager-server/internal/factory"
	"github.com/richarddeweerd/esp-manager-server/internal/manifest"
	"github.com/richarddeweerd/esp-manager-server/internal/store"
)

// Refusal is an upload that a check refused: an HTTP status, an error code and a message for
// people. It's also the JSON body the API answers with.
type Refusal struct {
	Status  int    `json:"-"`
	Code    string `json:"error"`
	Message string `json:"message"`
}

func (e *Refusal) Error() string { return e.Code + ": " + e.Message }

// Refuse makes a Refusal.
func Refuse(status int, code, format string, args ...any) *Refusal {
	return &Refusal{Status: status, Code: code, Message: fmt.Sprintf(format, args...)}
}

// File is an uploaded file, hashed and kept in a temporary file until it's placed or discarded.
type File struct {
	Temp   *os.File
	Size   int64
	SHA256 string
}

// Discard removes the temporary file, unless it was placed.
func (f *File) Discard() {
	if f != nil && f.Temp != nil {
		f.Temp.Close()
		os.Remove(f.Temp.Name())
		f.Temp = nil
	}
}

// Library is where images are kept. Publish holds its lock while it places files and stores the
// release, so a file isn't removed while a release that uses it is being stored.
type Library interface {
	sync.Locker
	// Place keeps the uploaded file f as the product's image with that SHA-256; a nil f means
	// the image must be there already. The caller holds the lock.
	Place(product, sha string, f *File) error
	// Remove removes the product's image with that SHA-256. The caller holds the lock.
	Remove(product, sha string) error
}

// Upload is what was sent.
type Upload struct {
	Product *store.Product
	Channel string
	// Manifest is the Manifest as sent; nil when the form had none.
	Manifest []byte
	// Image and Factory are the image and factory image; nil when the form had none. An upload
	// without an image publishes one the product has already, to promote a release.
	Image, Factory *File
	// Allows reports whether the sender may publish on a channel; nil allows all.
	Allows func(channel string) bool
	// Actor is who sent it, for the audit log.
	Actor string
}

// Result is a successful upload's outcome, as the API answers it.
type Result struct {
	Product   string `json:"product"`
	Channel   string `json:"channel"`
	Version   string `json:"version"`
	SHA256    string `json:"sha256"`
	Size      uint64 `json:"size"`
	Downgrade bool   `json:"downgrade"`
	Previous  string `json:"previous,omitempty"`
	// Unchanged is set when the channel served this Manifest already; a factory image sent with
	// it is still stored.
	Unchanged bool `json:"unchanged,omitempty"`
	// Factory is the factory image stored with the release, when the upload had one.
	Factory *FactoryInfo `json:"factory,omitempty"`
}

// FactoryInfo describes a stored factory image.
type FactoryInfo struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Chip   string `json:"chip"`
}

// Publisher publishes uploads.
type Publisher struct {
	DB           *sql.DB
	Images       Library
	MaxImageSize int64
	// Log reports what failed after the release was stored, such as removing a replaced file.
	Log func(msg string, args ...any)
}

// Publish runs the checks on u and publishes it, in this order: the channel and the sender's
// right to it, the Manifest's form, its signature being there, the image matching it, its size,
// the signature with the product's key in effect, the Manifest as devices will be served it,
// the factory image, and the version against the channel's. A failed check is a *Refusal; any
// other error is the server's.
func (p *Publisher) Publish(ctx context.Context, u Upload) (*Result, error) {
	product := u.Product
	if !store.ValidChannel(u.Channel) {
		return nil, Refuse(http.StatusBadRequest, "channel-invalid", "channel must be 1–32 of A–Z, a–z, 0–9, _ and -")
	}
	if u.Allows != nil && !u.Allows(u.Channel) {
		return nil, Refuse(http.StatusForbidden, "forbidden", "this key can't upload to channel %s", u.Channel)
	}

	// 1. The Manifest's form, and its signature being there.
	if u.Manifest == nil {
		return nil, Refuse(http.StatusBadRequest, "manifest-invalid", "the form has no manifest")
	}
	m, err := manifest.Parse(u.Manifest)
	if err == nil {
		err = m.Check(u.Manifest)
	}
	if err != nil {
		return nil, Refuse(http.StatusBadRequest, "manifest-invalid", "%v", err)
	}
	if m.ManifestSignature == "" {
		return nil, Refuse(http.StatusBadRequest, "unsigned",
			"the Manifest has no manifestSignature; sign it with EspManager 0.7.0's sign-firmware.py")
	}

	// 2. The image: the Manifest's size and SHA-256, and not too large.
	if m.Size > uint64(p.MaxImageSize) {
		return nil, Refuse(http.StatusRequestEntityTooLarge, "too-large",
			"the image is %d bytes; this server takes at most %d (MAX_IMAGE_SIZE)", m.Size, p.MaxImageSize)
	}
	if u.Image != nil {
		if uint64(u.Image.Size) != m.Size {
			return nil, Refuse(http.StatusBadRequest, "image-mismatch", "the image is %d bytes; the Manifest says %d", u.Image.Size, m.Size)
		}
		if u.Image.SHA256 != m.SHA256 {
			return nil, Refuse(http.StatusBadRequest, "image-mismatch", "the image's SHA-256 is %s; the Manifest says %s", u.Image.SHA256, m.SHA256)
		}
	} else {
		size, err := store.ImageSize(ctx, p.DB, product.ID, m.SHA256)
		if errors.Is(err, store.ErrNotFound) {
			return nil, Refuse(http.StatusBadRequest, "image-missing",
				"%s has no image with SHA-256 %s yet; send it as image", product.Name, m.SHA256)
		}
		if err != nil {
			return nil, err
		}
		if uint64(size) != m.Size {
			return nil, Refuse(http.StatusBadRequest, "image-mismatch", "the stored image is %d bytes; the Manifest says %d", size, m.Size)
		}
	}

	// 3. The signature, for the channel it's published on, with the product's key in effect.
	if err := p.checkSignature(ctx, product, m, u.Channel); err != nil {
		return nil, err
	}

	// What devices will be served must read the same and fit.
	served, err := ServedManifest(string(u.Manifest), m.SHA256)
	if err != nil {
		return nil, Refuse(http.StatusBadRequest, "manifest-invalid", "%v", err)
	}
	if len(served) > manifest.MaxSize {
		return nil, Refuse(http.StatusBadRequest, "manifest-invalid",
			"the Manifest as served is %d bytes, with url images/<sha256>.bin; devices read at most %d", len(served), manifest.MaxSize)
	}
	if again, err := manifest.Parse(served); err != nil || !bytes.Equal(again.Statement(u.Channel), m.Statement(u.Channel)) {
		return nil, fmt.Errorf("the served Manifest reads differently from the uploaded one (%v)", err)
	}

	// 4. The factory image: laid out for an empty device, with exactly this image as its app.
	fi, err := checkFactory(u.Factory, m)
	if err != nil {
		return nil, err
	}

	// 5. The version against the channel's, then publish.
	downgrades, _ := m.DowngradeVersions()
	rel := store.NewRelease{
		Product: product, Channel: u.Channel, Version: m.Version, SHA256: m.SHA256, Size: int64(m.Size),
		Manifest: string(u.Manifest), Downgrade: len(downgrades) > 0, UploadedBy: u.Actor, Factory: fi,
	}
	if rel.Downgrade {
		rel.DowngradeFrom = strings.Split(m.DowngradeFrom, ",")
	}
	published, err := p.store(ctx, rel, u)
	var conflict *store.Conflict
	if errors.As(err, &conflict) {
		return nil, conflictRefusal(conflict, m.Version, u.Channel)
	}
	if err != nil {
		return nil, err
	}
	out := &Result{Product: product.Name, Channel: u.Channel, Version: m.Version, SHA256: m.SHA256,
		Size: m.Size, Downgrade: rel.Downgrade, Previous: published.Previous, Unchanged: published.Unchanged}
	if fi != nil {
		out.Factory = &FactoryInfo{SHA256: fi.SHA256, Size: fi.Size, Chip: fi.Chip}
	}
	return out, nil
}

// store places the files and stores the release with the image library locked, and removes a
// factory image the release replaced.
func (p *Publisher) store(ctx context.Context, rel store.NewRelease, u Upload) (*store.Published, error) {
	p.Images.Lock()
	defer p.Images.Unlock()
	published, err := store.Publish(ctx, p.DB, rel, func() error {
		if err := p.Images.Place(rel.Product.Name, rel.SHA256, u.Image); err != nil {
			return err
		}
		if rel.Factory != nil {
			return p.Images.Place(rel.Product.Name, rel.Factory.SHA256, u.Factory)
		}
		return nil
	})
	if err == nil && published.ReplacedFactory != "" {
		// The database no longer knows it; a file left behind only takes space until the sweep.
		if err := p.Images.Remove(rel.Product.Name, published.ReplacedFactory); err != nil && p.Log != nil {
			p.Log("removing a replaced factory image", "product", rel.Product.Name,
				"sha256", published.ReplacedFactory, "error", err.Error())
		}
	}
	return published, err
}

func (p *Publisher) checkSignature(ctx context.Context, product *store.Product, m *manifest.Manifest, channel string) error {
	key, err := product.KeyInEffect(ctx, p.DB)
	if err != nil {
		return err
	}
	if key.PEM == "" {
		return Refuse(http.StatusConflict, "no-public-key",
			"product %s has no Public Key of its own and none from a group; set one before uploading", product.Name)
	}
	pub, err := manifest.ParsePublicKey(key.PEM)
	if err != nil {
		return fmt.Errorf("product %s's Public Key: %w", product.Name, err)
	}
	if !manifest.Verify(pub, m.Statement(channel), m.ManifestSignature) {
		whose := "of product " + product.Name
		if key.Group != "" {
			whose = "of group " + key.Group + ", which product " + product.Name + " uses"
		}
		return Refuse(http.StatusBadRequest, "signature-invalid",
			"manifestSignature doesn't verify for channel %s with the Public Key %s; sign the Manifest with --channel %s, with the Signing Key that belongs to that Public Key",
			channel, whose, channel)
	}
	return nil
}

func conflictRefusal(c *store.Conflict, version, channel string) *Refusal {
	switch c.Code {
	case "downgrade-not-from-current":
		return Refuse(http.StatusConflict, c.Code,
			"%s serves %s, which this downgrade's downgradeFrom doesn't name, so devices running %s would ignore it. Sign it again with --downgrade-from %s",
			channel, c.Current, c.Current, c.Current)
	case "older-than-current":
		return Refuse(http.StatusConflict, c.Code,
			"%s is older than %s, which %s serves. Devices that have %s ignore an older Manifest: make an earlier release current to hold back devices that haven't updated yet, or sign a downgrade (sign-firmware.py --downgrade-from %s) to bring them back",
			version, c.Current, channel, c.Current, c.Current)
	}
	return Refuse(http.StatusConflict, c.Code, "%s is already on channel %s (current: %s)", version, channel, c.Current)
}

// checkFactory checks an uploaded factory image against the Manifest, and returns what to store
// for it, or nil when the upload had none.
func checkFactory(f *File, m *manifest.Manifest) (*store.FactoryImage, error) {
	if f == nil {
		return nil, nil
	}
	var problem *factory.Problem
	img, err := factory.Read(f.Temp, f.Size)
	if errors.As(err, &problem) {
		return nil, Refuse(http.StatusBadRequest, "factory-invalid", "the factory image: %v", problem)
	}
	if err != nil {
		return nil, err
	}
	err = img.CheckApp(f.Temp, f.Size, m.Size, m.SHA256)
	if errors.As(err, &problem) {
		return nil, Refuse(http.StatusBadRequest, "factory-mismatch", "the factory image: %v", problem)
	}
	if err != nil {
		return nil, err
	}
	return &store.FactoryImage{AppSHA256: m.SHA256, SHA256: f.SHA256, Size: f.Size, Chip: img.Chip,
		ChipID: img.ChipID, FlashSize: img.FlashSize}, nil
}

// ServedManifest is the stored Manifest as devices get it: url points at images/<sha256>.bin,
// relative to the Manifest, and nothing else changes.
func ServedManifest(stored, sha string) ([]byte, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(stored), &fields); err != nil {
		return nil, fmt.Errorf("stored Manifest: %w", err)
	}
	url, _ := json.Marshal("images/" + sha + ".bin")
	fields["url"] = url
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // keep notes as written: < and > stay < and >
	if err := enc.Encode(fields); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
