package server

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/richarddeweerd/esp-manager-server/internal/factory"
	"github.com/richarddeweerd/esp-manager-server/internal/manifest"
	"github.com/richarddeweerd/esp-manager-server/internal/store"
)

// maxFactoryExtra is how much larger than MAX_IMAGE_SIZE a factory image may be: room for the
// bootloader and partition table in front of its app partition.
const maxFactoryExtra = 1 << 20

// POST /api/v1/products/<product>/releases takes a multipart form:
//
//	channel   the channel to publish on
//	manifest  the Manifest sign-firmware.py wrote, signed for that channel
//	image     the image; optional when the product already has an image with that SHA-256,
//	          which is how a release is promoted from one channel to another
//	factory   optional: the factory image (firmware.factory.bin), the whole flash for an empty
//	          device with the image in its first app partition, for the admin interface's
//	          install page
//
// and publishes the release on the channel once every check passes, in this order: the
// Manifest's form, its signature being there, the image matching it, its size, the signature,
// the factory image, and its version against the channel's. Each failure has its own error code.

func (s *Server) uploadRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/products/{product}/releases", s.upload)
}

// apiError is the JSON body of every failed API request.
type apiError struct {
	status  int
	Code    string `json:"error"`
	Message string `json:"message"`
}

func (e *apiError) Error() string { return e.Code + ": " + e.Message }

func fail(status int, code, format string, args ...any) *apiError {
	return &apiError{status: status, Code: code, Message: fmt.Sprintf(format, args...)}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.Encode(v)
}

// uploaded is a successful upload's answer.
type uploaded struct {
	Product   string `json:"product"`
	Channel   string `json:"channel"`
	Version   string `json:"version"`
	SHA256    string `json:"sha256"`
	Size      uint64 `json:"size"`
	Downgrade bool   `json:"downgrade"`
	Previous  string `json:"previous,omitempty"`
	Unchanged bool   `json:"unchanged,omitempty"`
	// Factory is the factory image stored with the release, when the upload had one.
	Factory *factoryInfo `json:"factory,omitempty"`
}

type factoryInfo struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Chip   string `json:"chip"`
}

// uploadTimeout is how long an upload's body may take, from the moment its sender is known.
const uploadTimeout = 10 * time.Minute

// limitUploadTime gives the request's body until s.uploadTimeout to arrive. Only senders that
// logged in or have an API key get this far, and only they can hold a connection open that long.
func (s *Server) limitUploadTime(w http.ResponseWriter) {
	// Not every ResponseWriter supports deadlines (tests' recorders don't); the server's does.
	http.NewResponseController(w).SetReadDeadline(time.Now().Add(s.uploadTimeout))
}

func (s *Server) upload(w http.ResponseWriter, r *http.Request) {
	res, err := s.doUpload(w, r)
	var ae *apiError
	switch {
	case errors.As(err, &ae):
		s.log.InfoContext(r.Context(), "upload refused", "product", r.PathValue("product"),
			"error", ae.Code, "message", ae.Message)
		writeJSON(w, ae.status, ae)
	case err != nil:
		s.log.ErrorContext(r.Context(), "upload failed", "product", r.PathValue("product"), "error", err.Error())
		writeJSON(w, http.StatusInternalServerError, fail(500, "internal", "the upload failed on the server"))
	case res.Unchanged:
		if res.Factory != nil {
			s.log.InfoContext(r.Context(), "factory image added", "product", res.Product, "channel", res.Channel,
				"version", res.Version, "chip", res.Factory.Chip)
		}
		writeJSON(w, http.StatusOK, res)
	default:
		s.log.InfoContext(r.Context(), "release published", "product", res.Product, "channel", res.Channel,
			"version", res.Version, "previous", res.Previous, "downgrade", res.Downgrade)
		writeJSON(w, http.StatusCreated, res)
	}
}

// form is what the multipart body held.
type form struct {
	// csrf is the admin interface's CSRF token; the API's form has none.
	csrf     string
	channel  string
	manifest []byte
	image    received
	factory  received
}

// received is a file the form held, written to a temporary file under the images folder while
// hashing it; file is nil when the form had none.
type received struct {
	file *os.File
	size int64
	sha  string
}

func (r *received) discard() {
	if r.file != nil {
		r.file.Close()
		os.Remove(r.file.Name())
		r.file = nil
	}
}

func (f *form) close() {
	f.image.discard()
	f.factory.discard()
}

func (s *Server) doUpload(w http.ResponseWriter, r *http.Request) (*uploaded, error) {
	ctx := r.Context()
	token, ok := bearerToken(r)
	if !ok {
		return nil, fail(http.StatusUnauthorized, "unauthorized", "send an API key as Authorization: Bearer espms_…")
	}
	key, err := store.AuthenticateAPIKey(ctx, s.db, token)
	if errors.Is(err, store.ErrBadKey) {
		return nil, fail(http.StatusUnauthorized, "unauthorized", "the API key is unknown, revoked or wrong")
	}
	if err != nil {
		return nil, err
	}
	// A product key names its product; a group key covers whatever is in its group now. An
	// unknown product gets the same answer as one the key doesn't cover.
	product, err := store.ProductByName(ctx, s.db, r.PathValue("product"))
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if product == nil || !key.Covers(product) {
		if key.GroupID != 0 {
			return nil, fail(http.StatusForbidden, "forbidden", "this key uploads to the products in group %s only", key.Group)
		}
		return nil, fail(http.StatusForbidden, "forbidden", "this key uploads to %s only", key.Product)
	}
	s.limitUploadTime(w)

	f, err := s.readForm(r, "")
	if f != nil {
		defer f.close()
	}
	if err != nil {
		return nil, err
	}
	if !store.ValidChannel(f.channel) {
		return nil, fail(http.StatusBadRequest, "channel-invalid", "channel must be 1–32 of A–Z, a–z, 0–9, _ and -")
	}
	if !key.Allows(f.channel) {
		return nil, fail(http.StatusForbidden, "forbidden", "this key can't upload to channel %s", f.channel)
	}
	return s.publishUpload(r, product, f, key.Actor())
}

// publishUpload runs the checks on an upload whose sender may publish to f.channel, and publishes
// it. The API and the admin interface both come here.
func (s *Server) publishUpload(r *http.Request, product *store.Product, f *form, actor string) (*uploaded, error) {
	ctx := r.Context()
	if !store.ValidChannel(f.channel) {
		return nil, fail(http.StatusBadRequest, "channel-invalid", "channel must be 1–32 of A–Z, a–z, 0–9, _ and -")
	}

	// 1. The Manifest's form, and its signature being there.
	if f.manifest == nil {
		return nil, fail(http.StatusBadRequest, "manifest-invalid", "the form has no manifest")
	}
	m, err := manifest.Parse(f.manifest)
	if err == nil {
		err = m.Check(f.manifest)
	}
	if err != nil {
		return nil, fail(http.StatusBadRequest, "manifest-invalid", "%v", err)
	}
	if m.ManifestSignature == "" {
		return nil, fail(http.StatusBadRequest, "unsigned",
			"the Manifest has no manifestSignature; sign it with EspManager 0.7.0's sign-firmware.py")
	}

	// 2. The image: the Manifest's size and SHA-256, and not too large.
	if m.Size > uint64(s.cfg.MaxImageSize) {
		return nil, fail(http.StatusRequestEntityTooLarge, "too-large",
			"the image is %d bytes; this server takes at most %d (MAX_IMAGE_SIZE)", m.Size, s.cfg.MaxImageSize)
	}
	if f.image.file != nil {
		if uint64(f.image.size) != m.Size {
			return nil, fail(http.StatusBadRequest, "image-mismatch", "the image is %d bytes; the Manifest says %d", f.image.size, m.Size)
		}
		if f.image.sha != m.SHA256 {
			return nil, fail(http.StatusBadRequest, "image-mismatch", "the image's SHA-256 is %s; the Manifest says %s", f.image.sha, m.SHA256)
		}
	} else {
		size, err := store.ImageSize(ctx, s.db, product.ID, m.SHA256)
		if errors.Is(err, store.ErrNotFound) {
			return nil, fail(http.StatusBadRequest, "image-missing",
				"%s has no image with SHA-256 %s yet; send it as image", product.Name, m.SHA256)
		}
		if err != nil {
			return nil, err
		}
		if uint64(size) != m.Size {
			return nil, fail(http.StatusBadRequest, "image-mismatch", "the stored image is %d bytes; the Manifest says %d", size, m.Size)
		}
	}

	// 3. The signature, for the channel it's published on.
	// The product's own key, else its group's.
	key, err := product.KeyInEffect(ctx, s.db)
	if err != nil {
		return nil, err
	}
	if key.PEM == "" {
		return nil, fail(http.StatusConflict, "no-public-key",
			"product %s has no Public Key of its own and none from a group; set one before uploading", product.Name)
	}
	pub, err := manifest.ParsePublicKey(key.PEM)
	if err != nil {
		return nil, fmt.Errorf("product %s's Public Key: %w", product.Name, err)
	}
	if !manifest.Verify(pub, m.Statement(f.channel), m.ManifestSignature) {
		whose := "of product " + product.Name
		if key.Group != "" {
			whose = "of group " + key.Group + ", which product " + product.Name + " uses"
		}
		return nil, fail(http.StatusBadRequest, "signature-invalid",
			"manifestSignature doesn't verify for channel %s with the Public Key %s; sign the Manifest with --channel %s, with the Signing Key that belongs to that Public Key",
			f.channel, whose, f.channel)
	}

	// What devices will be served must read the same and fit.
	served, err := ServedManifest(string(f.manifest), m.SHA256)
	if err != nil {
		return nil, fail(http.StatusBadRequest, "manifest-invalid", "%v", err)
	}
	if len(served) > manifest.MaxSize {
		return nil, fail(http.StatusBadRequest, "manifest-invalid",
			"the Manifest as served is %d bytes, with url images/<sha256>.bin; devices read at most %d", len(served), manifest.MaxSize)
	}
	if again, err := manifest.Parse(served); err != nil || !bytes.Equal(again.Statement(f.channel), m.Statement(f.channel)) {
		return nil, fmt.Errorf("the served Manifest reads differently from the uploaded one (%v)", err)
	}

	// 4. The factory image: laid out for an empty device, with exactly this image as its app.
	fi, err := checkFactory(&f.factory, m)
	if err != nil {
		return nil, err
	}

	// 5. The version against the channel's, then publish.
	downgrades, _ := m.DowngradeVersions()
	rel := store.NewRelease{
		Product: product, Channel: f.channel, Version: m.Version, SHA256: m.SHA256, Size: int64(m.Size),
		Manifest: string(f.manifest), Downgrade: len(downgrades) > 0, UploadedBy: actor, Factory: fi,
	}
	if rel.Downgrade {
		rel.DowngradeFrom = strings.Split(m.DowngradeFrom, ",")
	}
	s.images.Lock()
	published, err := store.Publish(ctx, s.db, rel, func() error {
		if err := s.placeImage(product.Name, m.SHA256, &f.image); err != nil {
			return err
		}
		if fi != nil {
			return s.placeImage(product.Name, fi.SHA256, &f.factory)
		}
		return nil
	})
	if err == nil && published.ReplacedFactory != "" {
		// The database no longer knows it; a file left behind only takes space until the sweep.
		if err := os.Remove(s.imagePath(product.Name, published.ReplacedFactory)); err != nil {
			s.log.Error("removing a replaced factory image", "product", product.Name,
				"sha256", published.ReplacedFactory, "error", err.Error())
		}
	}
	s.images.Unlock()
	var conflict *store.Conflict
	if errors.As(err, &conflict) {
		if conflict.Code == "downgrade-not-from-current" {
			return nil, fail(http.StatusConflict, conflict.Code,
				"%s serves %s, which this downgrade's downgradeFrom doesn't name, so devices running %s would ignore it. Sign it again with --downgrade-from %s",
				f.channel, conflict.Current, conflict.Current, conflict.Current)
		}
		if conflict.Code == "older-than-current" {
			return nil, fail(http.StatusConflict, conflict.Code,
				"%s is older than %s, which %s serves. Devices that have %s ignore an older Manifest: make an earlier release current to hold back devices that haven't updated yet, or sign a downgrade (sign-firmware.py --downgrade-from %s) to bring them back",
				m.Version, conflict.Current, f.channel, conflict.Current, conflict.Current)
		}
		return nil, fail(http.StatusConflict, conflict.Code, "%s is already on channel %s (current: %s)", m.Version, f.channel, conflict.Current)
	}
	if err != nil {
		return nil, err
	}
	out := &uploaded{Product: product.Name, Channel: f.channel, Version: m.Version, SHA256: m.SHA256,
		Size: m.Size, Downgrade: rel.Downgrade, Previous: published.Previous, Unchanged: published.Unchanged}
	if fi != nil {
		out.Factory = &factoryInfo{SHA256: fi.SHA256, Size: fi.Size, Chip: fi.Chip}
	}
	return out, nil
}

// checkFactory checks an uploaded factory image against the Manifest, and returns what to store
// for it, or nil when the upload had none.
func checkFactory(r *received, m *manifest.Manifest) (*store.FactoryImage, error) {
	if r.file == nil {
		return nil, nil
	}
	var problem *factory.Problem
	img, err := factory.Read(r.file, r.size)
	if errors.As(err, &problem) {
		return nil, fail(http.StatusBadRequest, "factory-invalid", "the factory image: %v", problem)
	}
	if err != nil {
		return nil, err
	}
	err = img.CheckApp(r.file, r.size, m.Size, m.SHA256)
	if errors.As(err, &problem) {
		return nil, fail(http.StatusBadRequest, "factory-mismatch", "the factory image: %v", problem)
	}
	if err != nil {
		return nil, err
	}
	return &store.FactoryImage{AppSHA256: m.SHA256, SHA256: r.sha, Size: r.size, Chip: img.Chip,
		ChipID: img.ChipID, FlashSize: img.FlashSize}, nil
}

// readForm reads the multipart body, writing the image and factory image to temporary files under
// the images folder while hashing them. The body may be at most twice MAX_IMAGE_SIZE plus 1 MiB
// and 64 KiB: an image and a factory image holding it. A non-empty csrf is
// the admin interface's: the form's csrf field must match it and come first, so nothing of a forged
// form is stored.
func (s *Server) readForm(r *http.Request, csrf string) (*form, error) {
	withCSRF := csrf != ""
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if ct != "multipart/form-data" {
		return nil, fail(http.StatusBadRequest, "form-invalid", "send multipart/form-data with channel, manifest and image")
	}
	body := http.MaxBytesReader(nil, r.Body, 2*s.cfg.MaxImageSize+maxFactoryExtra+64<<10)
	r.Body = body
	mr, err := r.MultipartReader()
	if err != nil {
		return nil, fail(http.StatusBadRequest, "form-invalid", "%v", err)
	}
	f := &form{}
	seen := map[string]bool{}
	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return f, s.bodyError(err)
		}
		name := part.FormName()
		if seen[name] {
			return f, fail(http.StatusBadRequest, "form-invalid", "%s is in the form more than once", name)
		}
		seen[name] = true
		if withCSRF && name != "csrf" && !tokensMatch(f.csrf, csrf) {
			return f, errForgedForm
		}
		switch {
		case name == "csrf" && withCSRF:
			b, err := io.ReadAll(io.LimitReader(part, 129))
			if err != nil {
				return f, s.bodyError(err)
			}
			f.csrf = string(b)
			if !tokensMatch(f.csrf, csrf) {
				return f, errForgedForm
			}
		case name == "channel":
			b, err := io.ReadAll(io.LimitReader(part, 65))
			if err != nil {
				return f, s.bodyError(err)
			}
			if len(b) > 64 {
				return f, fail(http.StatusBadRequest, "channel-invalid", "channel is too long")
			}
			f.channel = string(b)
		case name == "manifest":
			b, err := io.ReadAll(io.LimitReader(part, manifest.MaxSize+1))
			if err != nil {
				return f, s.bodyError(err)
			}
			if len(b) > manifest.MaxSize {
				return f, fail(http.StatusBadRequest, "manifest-invalid", "the Manifest is over %d bytes", manifest.MaxSize)
			}
			if len(b) > 0 {
				f.manifest = b
			}
		case name == "image":
			if err := s.receive(&f.image, part, "image", s.cfg.MaxImageSize); err != nil {
				return f, err
			}
		case name == "factory":
			if err := s.receive(&f.factory, part, "factory image", s.cfg.MaxImageSize+maxFactoryExtra); err != nil {
				return f, err
			}
		default:
			return f, fail(http.StatusBadRequest, "form-invalid", "unknown form field %q; send channel, manifest, image and factory", name)
		}
	}
	return f, nil
}

// errForgedForm is an admin upload without the session's CSRF token as its first field.
var errForgedForm = fail(http.StatusForbidden, "forbidden", "the form didn't come from this site's own page")

// receive writes a file field of at most limit bytes to a temporary file. An empty one with no
// file name is a browser's file field with no file chosen, and counts as none.
func (s *Server) receive(f *received, part *multipart.Part, what string, limit int64) error {
	dir := filepath.Join(s.cfg.DataDir, "images", ".incoming")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	var rnd [8]byte
	rand.Read(rnd[:])
	tmp, err := os.OpenFile(filepath.Join(dir, hex.EncodeToString(rnd[:])), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	f.file = tmp
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(part, limit+1))
	if err != nil {
		return s.bodyError(err)
	}
	if n > limit {
		return fail(http.StatusRequestEntityTooLarge, "too-large", "the %s is over %d bytes", what, limit)
	}
	if n == 0 && part.FileName() == "" {
		f.discard()
		return nil
	}
	if n == 0 {
		code := "image-mismatch"
		if what != "image" {
			code = "factory-invalid"
		}
		return fail(http.StatusBadRequest, code, "the %s is empty", what)
	}
	f.size, f.sha = n, hex.EncodeToString(h.Sum(nil))
	return tmp.Sync()
}

func (s *Server) bodyError(err error) error {
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		return fail(http.StatusRequestEntityTooLarge, "too-large", "the upload is over %d bytes", tooBig.Limit)
	}
	return fail(http.StatusBadRequest, "form-invalid", "reading the form: %v", err)
}

// placeImage puts an uploaded image or factory image at images/<product>/<sha256>.bin. A file with
// that name is already the same bytes, so it's kept. Without an upload, the file must be there.
func (s *Server) placeImage(product, sha string, f *received) error {
	target := s.imagePath(product, sha)
	if f.file == nil {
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
	if err := os.Rename(f.file.Name(), target); err != nil {
		return err
	}
	f.file.Close()
	f.file = nil
	if d, err := os.Open(filepath.Dir(target)); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}
