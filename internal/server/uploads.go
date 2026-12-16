package server

import (
	"context"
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
	"time"

	"github.com/richarddeweerd/esp-manager-server/internal/manifest"
	"github.com/richarddeweerd/esp-manager-server/internal/publish"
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
type apiError = publish.Refusal

func fail(status int, code, format string, args ...any) *apiError {
	return publish.Refuse(status, code, format, args...)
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
		writeJSON(w, ae.Status, ae)
	case err != nil:
		s.log.ErrorContext(r.Context(), "upload failed", "product", r.PathValue("product"), "error", err.Error())
		writeJSON(w, http.StatusInternalServerError, fail(500, "internal", "the upload failed on the server"))
	case res.Unchanged:
		s.logPublished(r.Context(), res, "")
		writeJSON(w, http.StatusOK, res)
	default:
		s.logPublished(r.Context(), res, "")
		writeJSON(w, http.StatusCreated, res)
	}
}

// logPublished logs what an upload changed; by is the admin who sent it, "" for an API key.
func (s *Server) logPublished(ctx context.Context, res *publish.Result, by string) {
	args := []any{"product", res.Product, "channel", res.Channel, "version", res.Version}
	if by != "" {
		args = append(args, "by", by)
	}
	switch {
	case res.Unchanged && res.Factory != nil:
		s.log.InfoContext(ctx, "factory image added", append(args, "chip", res.Factory.Chip)...)
	case !res.Unchanged:
		s.log.InfoContext(ctx, "release published", append(args, "previous", res.Previous, "downgrade", res.Downgrade)...)
	}
}

// publisher publishes uploads into the server's database and images folder.
func (s *Server) publisher() *publish.Publisher {
	return &publish.Publisher{DB: s.db, Images: serverImages{s}, MaxImageSize: s.cfg.MaxImageSize, Log: s.log.Error}
}

// serverImages is the images folder as publish.Library.
type serverImages struct{ s *Server }

func (l serverImages) Lock()   { l.s.images.Lock() }
func (l serverImages) Unlock() { l.s.images.Unlock() }
func (l serverImages) Place(product, sha string, f *publish.File) error {
	return l.s.placeImage(product, sha, f)
}
func (l serverImages) Remove(product, sha string) error {
	return os.Remove(l.s.imagePath(product, sha))
}

// form is what the multipart body held.
type form struct {
	// csrf is the admin interface's CSRF token; the API's form has none.
	csrf     string
	channel  string
	manifest []byte
	// image and factory are nil when the form had none.
	image, factory *publish.File
}

func (f *form) close() {
	f.image.Discard()
	f.factory.Discard()
}

// upload is the form as an upload to product by actor.
func (f *form) upload(product *store.Product, actor string) publish.Upload {
	return publish.Upload{Product: product, Channel: f.channel, Manifest: f.manifest, Image: f.image, Factory: f.factory, Actor: actor}
}

func (s *Server) doUpload(w http.ResponseWriter, r *http.Request) (*publish.Result, error) {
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
		return nil, fail(http.StatusForbidden, "forbidden", "this key uploads to %s only", key.Describe())
	}
	s.limitUploadTime(w)

	f, err := s.readForm(r, "")
	if f != nil {
		defer f.close()
	}
	if err != nil {
		return nil, err
	}
	u := f.upload(product, key.Actor())
	u.Allows = key.Allows
	return s.publisher().Publish(ctx, u)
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
			if f.image, err = s.receive(part, "image", s.cfg.MaxImageSize); err != nil {
				return f, err
			}
		case name == "factory":
			if f.factory, err = s.receive(part, "factory image", s.cfg.MaxImageSize+maxFactoryExtra); err != nil {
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
// file name is a browser's file field with no file chosen, and counts as none (nil). The file is
// returned with an error too, so the form's close removes it.
func (s *Server) receive(part *multipart.Part, what string, limit int64) (*publish.File, error) {
	dir := filepath.Join(s.cfg.DataDir, "images", ".incoming")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	var rnd [8]byte
	rand.Read(rnd[:])
	tmp, err := os.OpenFile(filepath.Join(dir, hex.EncodeToString(rnd[:])), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	f := &publish.File{Temp: tmp}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(part, limit+1))
	if err != nil {
		return f, s.bodyError(err)
	}
	if n > limit {
		return f, fail(http.StatusRequestEntityTooLarge, "too-large", "the %s is over %d bytes", what, limit)
	}
	if n == 0 && part.FileName() == "" {
		f.Discard()
		return nil, nil
	}
	if n == 0 {
		code := "image-mismatch"
		if what != "image" {
			code = "factory-invalid"
		}
		return f, fail(http.StatusBadRequest, code, "the %s is empty", what)
	}
	f.Size, f.SHA256 = n, hex.EncodeToString(h.Sum(nil))
	return f, tmp.Sync()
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
func (s *Server) placeImage(product, sha string, f *publish.File) error {
	target := s.imagePath(product, sha)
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
