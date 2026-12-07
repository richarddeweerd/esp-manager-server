package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/richarddeweerd/esp-manager-server/internal/store"
)

// What devices see, for a product served at /<product>/:
//
//	GET /<product>/<channel>.json        the channel's current Manifest
//	GET /<product>/images/<sha256>.bin   an image, by its SHA-256
//
// Neither ever redirects or sets a cookie. A product may require a device token, sent as
// "Authorization: Bearer <token>" through EspManager's addHeader().

func (s *Server) deviceRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /{product}/{file}", s.manifest)
	mux.HandleFunc("GET /{product}/images/{file}", s.image)
}

// product looks up the request's product and checks its device token. It writes the answer and
// returns nil when the request can't go on.
func (s *Server) product(w http.ResponseWriter, r *http.Request) *store.Product {
	p, err := store.ProductByName(r.Context(), s.db, r.PathValue("product"))
	if errors.Is(err, store.ErrNotFound) {
		deviceError(w, http.StatusNotFound, "not found")
		return nil
	}
	if err != nil {
		s.internalError(w, r, err)
		return nil
	}
	if p.RequiresToken() {
		token, ok := bearerToken(r)
		if !ok || !p.TokenMatches(token) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+p.Name+`"`)
			deviceError(w, http.StatusUnauthorized, "this product needs a device token")
			return nil
		}
	}
	return p
}

func bearerToken(r *http.Request) (string, bool) {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	token = strings.TrimSpace(token)
	return token, token != ""
}

func (s *Server) manifest(w http.ResponseWriter, r *http.Request) {
	channel, ok := strings.CutSuffix(r.PathValue("file"), ".json")
	if !ok || !store.ValidChannel(channel) {
		deviceError(w, http.StatusNotFound, "not found")
		return
	}
	p := s.product(w, r)
	if p == nil {
		return
	}
	current, err := store.Current(r.Context(), s.db, p.ID, channel)
	if errors.Is(err, store.ErrNotFound) {
		deviceError(w, http.StatusNotFound, "no release on this channel")
		return
	}
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	body, err := ServedManifest(current.Manifest, current.SHA256)
	if err != nil {
		s.internalError(w, r, fmt.Errorf("product %s, channel %s, version %s: %w", p.Name, channel,
			current.Version, err))
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-cache")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		w.Write(body)
		s.counts.Add(p.ID, store.CountManifest, channel)
	}
}

// ServedManifest returns a stored Manifest as devices get it: the same, except that url names the
// content-addressed image, images/<sha256>.bin, relative to the Manifest. url isn't part of the
// Signed Statement, so this doesn't touch the signature.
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

func (s *Server) image(w http.ResponseWriter, r *http.Request) {
	sha, ok := strings.CutSuffix(r.PathValue("file"), ".bin")
	if !ok || !store.ValidSHA256(sha) {
		deviceError(w, http.StatusNotFound, "not found")
		return
	}
	p := s.product(w, r)
	if p == nil {
		return
	}
	size, err := store.ImageSize(r.Context(), s.db, p.ID, sha)
	if errors.Is(err, store.ErrNotFound) {
		deviceError(w, http.StatusNotFound, "not found")
		return
	}
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	f, err := os.Open(s.imagePath(p.Name, sha))
	if err != nil {
		s.internalError(w, r, fmt.Errorf("image %s/%s is in the database but not on disk: %w", p.Name, sha, err))
		return
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || st.Size() != size {
		s.internalError(w, r, fmt.Errorf("image %s/%s on disk doesn't have its %d bytes", p.Name, sha, size))
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	// A shared cache may keep an answer to a request with a token only when it says public, and
	// would then hand it to anyone: behind a token, only the device itself may keep it.
	if p.RequiresToken() {
		h.Set("Cache-Control", "private, max-age=31536000, immutable")
	} else {
		h.Set("Cache-Control", "public, max-age=31536000, immutable")
	}
	h.Set("ETag", `"`+sha+`"`)
	// ServeContent sets Content-Length and answers HEAD, Range and If-None-Match; a zero time
	// leaves out Last-Modified, which an immutable name doesn't need.
	rec := &statusRecorder{ResponseWriter: w}
	http.ServeContent(rec, r, "", time.Time{}, f)
	// Only whole downloads count: not HEAD, a 304 or a part asked for with Range.
	if r.Method == http.MethodGet && rec.status == http.StatusOK {
		s.counts.Add(p.ID, store.CountImage, sha)
	}
}

func (s *Server) imagePath(product, sha string) string {
	return filepath.Join(s.cfg.DataDir, "images", product, sha+".bin")
}

// deviceError answers with a short plain-text message, which ends up in the device's log.
func deviceError(w http.ResponseWriter, status int, msg string) {
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	fmt.Fprintln(w, msg)
}

func (s *Server) internalError(w http.ResponseWriter, r *http.Request, err error) {
	s.log.ErrorContext(r.Context(), "request failed", "method", r.Method, "path", r.URL.Path,
		"error", err.Error())
	deviceError(w, http.StatusInternalServerError, "internal error")
}
