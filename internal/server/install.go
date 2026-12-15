package server

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/richarddeweerd/esp-manager-server/internal/store"
)

// The install page flashes a channel's current release onto an empty device over USB, from the
// admin's browser: Web Serial and esptool-js, served by this server. The device then starts as if
// it came from the factory, with that release.

// esptool-js, vendored by scripts/update-esptool-js.sh. The test checks the file against this hash.
const (
	esptoolJSVersion = "0.7.1"
	esptoolJSSHA256  = "d6a4b0b7c9b747a7370cfa976164a962f56332d5faa7c3b45cdb95a2a8b1d456"
)

// installPolicy is the install page's Content-Security-Policy: the admin interface's, plus scripts
// and fetches from this server only.
const installPolicy = contentSecurityPolicy + "; script-src 'self'; connect-src 'self'"

func (s *Server) installRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/products/{product}/install/{channel}", s.loggedIn(s.installPage))
	mux.HandleFunc("GET /admin/products/{product}/factory/{file}", s.loggedIn(s.factoryFile))
	mux.HandleFunc("POST /admin/products/{product}/releases/{id}/flashed", s.checkedForm(s.flashed))
	// The public install page (US19.11.5), for anyone with the link. Its factory image is four
	// segments deep: three would clash with the device routes' /{product}/images/{file}.
	mux.HandleFunc("GET /install/{slug}", s.publicInstallPage)
	mux.HandleFunc("GET /install/{slug}/files/factory.bin", s.publicFactoryFile)
	mux.HandleFunc("POST /install/{slug}/installed", s.publicInstalled)
	for path, file := range map[string]string{
		"/static/install.js":           "web/static/install.js",
		"/static/esptool-js/bundle.js": "web/static/esptool-js/bundle.js",
	} {
		b, err := staticFiles.ReadFile(file)
		if err != nil {
			panic(err)
		}
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
			w.Header().Set("Cache-Control", "no-cache")
			w.Write(b)
		})
	}
}

type installData struct {
	Product *store.Product
	Channel string
	Release *store.Release
	Factory *store.FactoryImage
	// FactoryURL is where the page fetches the factory image, and ReportURL where it reports the
	// result: the audit log on the admin page, a count on the public one.
	FactoryURL, ReportURL string
	EsptoolVersion        string
	// Public is set on the public install page, which shows no admin links.
	Public bool
}

func (s *Server) installPage(w http.ResponseWriter, r *http.Request) {
	p := s.adminProduct(w, r)
	if p == nil {
		return
	}
	sess := s.session(r)
	channel := r.PathValue("channel")
	if !store.ValidChannel(channel) {
		s.renderError(w, sess, http.StatusNotFound, p.Name+" has no channel "+channel+".")
		return
	}
	rel, err := store.ServedRelease(r.Context(), s.db, p.ID, channel)
	if errors.Is(err, store.ErrNotFound) {
		s.renderError(w, sess, http.StatusNotFound, p.Name+" has no channel "+channel+".")
		return
	}
	if err != nil {
		s.pageError(w, r, sess, err)
		return
	}
	fi, err := store.FactoryImageFor(r.Context(), s.db, p.ID, rel.SHA256)
	if errors.Is(err, store.ErrNotFound) {
		s.renderError(w, sess, http.StatusNotFound, rel.Version+", the release "+channel+" serves, has no factory image. "+
			"Upload its firmware.factory.bin with the Manifest to install it on new devices.")
		return
	}
	if err != nil {
		s.pageError(w, r, sess, err)
		return
	}
	var buf strings.Builder
	if err := s.pages["install"].ExecuteTemplate(&buf, "layout", view{Title: "Install " + p.Name, Session: sess,
		Data: installData{Product: p, Channel: channel, Release: rel, Factory: fi,
			FactoryURL:     "/admin/products/" + p.Name + "/factory/" + rel.SHA256 + ".bin",
			ReportURL:      "/admin/products/" + p.Name + "/releases/" + strconv.FormatInt(rel.ID, 10) + "/flashed",
			EsptoolVersion: esptoolJSVersion}}); err != nil {
		s.log.Error("rendering a page", "page", "install", "error", err.Error())
		http.Error(w, "the page failed to render", http.StatusInternalServerError)
		return
	}
	writeInstallPage(w, buf.String())
}

func writeInstallPage(w http.ResponseWriter, page string) {
	pageHeaders(w)
	h := w.Header()
	h.Set("Content-Security-Policy", installPolicy)
	h.Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(page))
}

// offered returns the product behind a public install link with the release its page offers and
// that release's factory image. A link that isn't on answers 404, and an offer that can't be
// installed (the channel serves nothing, or the release has no factory image) 503, both without
// naming anything; ok is false when the request has been answered.
func (s *Server) offered(w http.ResponseWriter, r *http.Request) (*store.Product, *store.Release, *store.FactoryImage, bool) {
	p, err := store.ProductByInstallSlug(r.Context(), s.db, r.PathValue("slug"))
	if errors.Is(err, store.ErrNotFound) {
		s.renderError(w, nil, http.StatusNotFound, "This install link doesn't work (any more). Ask whoever gave it to you for a new one.")
		return nil, nil, nil, false
	}
	var rel *store.Release
	var fi *store.FactoryImage
	if err == nil {
		rel, err = store.OfferedRelease(r.Context(), s.db, p)
	}
	if err == nil {
		fi, err = store.FactoryImageFor(r.Context(), s.db, p.ID, rel.SHA256)
	}
	if errors.Is(err, store.ErrNotFound) {
		s.renderError(w, nil, http.StatusServiceUnavailable, "Nothing can be installed from this page right now. Try again later.")
		return nil, nil, nil, false
	}
	if err != nil {
		s.pageError(w, r, nil, err)
		return nil, nil, nil, false
	}
	return p, rel, fi, true
}

// publicInstallPage is the install page for anyone with the product's secret link: the release
// the admin chose, and nothing to choose.
func (s *Server) publicInstallPage(w http.ResponseWriter, r *http.Request) {
	p, rel, fi, ok := s.offered(w, r)
	if !ok {
		return
	}
	base := "/install/" + p.Install.Slug
	var buf strings.Builder
	if err := s.pages["install"].ExecuteTemplate(&buf, "layout", view{Title: "Install " + p.Name,
		Data: installData{Product: p, Release: rel, Factory: fi, Public: true,
			FactoryURL: base + "/files/factory.bin", ReportURL: base + "/installed",
			EsptoolVersion: esptoolJSVersion}}); err != nil {
		s.log.Error("rendering a page", "page", "install", "error", err.Error())
		http.Error(w, "the page failed to render", http.StatusInternalServerError)
		return
	}
	writeInstallPage(w, buf.String())
}

// publicFactoryFile sends the factory image of the release the public page offers, and no other.
func (s *Server) publicFactoryFile(w http.ResponseWriter, r *http.Request) {
	p, _, fi, ok := s.offered(w, r)
	if !ok {
		return
	}
	s.sendFactoryImage(w, r, p, fi)
}

// publicInstalled counts a board installed from the public page, for the release it offers. Only
// the page itself may report (same origin); nothing about the visitor or the board is kept.
func (s *Server) publicInstalled(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Origin") == "" || !s.sameOrigin(r) {
		http.Error(w, "only the install page may report", http.StatusForbidden)
		return
	}
	p, err := store.ProductByInstallSlug(r.Context(), s.db, r.PathValue("slug"))
	var rel *store.Release
	if err == nil {
		rel, err = store.OfferedRelease(r.Context(), s.db, p)
	}
	if errors.Is(err, store.ErrNotFound) {
		http.Error(w, "no such install page", http.StatusNotFound)
		return
	}
	if err != nil {
		s.log.Error("counting an install", "error", err.Error())
		http.Error(w, "the server failed", http.StatusInternalServerError)
		return
	}
	s.counts.Add(p.ID, store.CountInstall, strconv.FormatInt(rel.ID, 10))
	s.log.Info("device installed from the public page", "product", p.Name, "version", rel.Version)
	w.WriteHeader(http.StatusNoContent)
}

// factoryFile sends the factory image of the product's app image <sha256>.bin, to logged-in admins
// only: devices never fetch it.
func (s *Server) factoryFile(w http.ResponseWriter, r *http.Request) {
	p := s.adminProduct(w, r)
	if p == nil {
		return
	}
	sess := s.session(r)
	appSHA, ok := strings.CutSuffix(r.PathValue("file"), ".bin")
	var fi *store.FactoryImage
	err := store.ErrNotFound
	if ok && store.ValidSHA256(appSHA) {
		fi, err = store.FactoryImageFor(r.Context(), s.db, p.ID, appSHA)
	}
	if errors.Is(err, store.ErrNotFound) {
		s.renderError(w, sess, http.StatusNotFound, p.Name+" has no such factory image.")
		return
	}
	if err != nil {
		s.pageError(w, r, sess, err)
		return
	}
	s.sendFactoryImage(w, r, p, fi)
}

func (s *Server) sendFactoryImage(w http.ResponseWriter, r *http.Request, p *store.Product, fi *store.FactoryImage) {
	appSHA := fi.AppSHA256
	f, err := os.Open(s.imagePath(p.Name, fi.SHA256))
	if err != nil {
		s.pageError(w, r, s.session(r), fmt.Errorf("factory image %s/%s is in the database but not on disk: %w", p.Name, fi.SHA256, err))
		return
	}
	defer f.Close()
	// As for device images: a file cut short or replaced on disk is refused here, not found out by
	// the install page after it has erased the board.
	if st, err := f.Stat(); err != nil || st.Size() != fi.Size {
		s.pageError(w, r, s.session(r), fmt.Errorf("factory image %s/%s on disk doesn't have its %d bytes", p.Name, fi.SHA256, fi.Size))
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Disposition", `attachment; filename="`+p.Name+"-"+appSHA[:12]+`.factory.bin"`)
	http.ServeContent(w, r, "", time.Time{}, f)
}

var macAddress = regexp.MustCompile(`^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`)

// flashed records in the audit log what the install page did with a release: result ok or failed,
// the board's chip and MAC address as esptool-js read them, and the error when it failed.
func (s *Server) flashed(w http.ResponseWriter, r *http.Request) {
	sess := s.session(r)
	p, err := store.ProductByName(r.Context(), s.db, r.PathValue("product"))
	var rel *store.Release
	if err == nil {
		var id int64
		if id, err = strconv.ParseInt(r.PathValue("id"), 10, 64); err == nil {
			rel, err = store.ReleaseByID(r.Context(), s.db, p.ID, id)
		}
	}
	if err != nil {
		if errors.Is(err, store.ErrNotFound) || errors.Is(err, strconv.ErrSyntax) || errors.Is(err, strconv.ErrRange) {
			http.Error(w, "no such release", http.StatusNotFound)
			return
		}
		s.log.Error("recording a flashed device", "error", err.Error())
		http.Error(w, "the server failed", http.StatusInternalServerError)
		return
	}
	f := r.PostForm
	result, chip, mac, problem := f.Get("result"), f.Get("chip"), strings.ToLower(f.Get("mac")), f.Get("error")
	if (result != "ok" && result != "failed") || len(chip) > 32 || !printable(chip) ||
		(mac != "" && !macAddress.MatchString(mac)) || len(problem) > 300 || !printable(problem) {
		http.Error(w, "result, chip, mac or error isn't valid", http.StatusBadRequest)
		return
	}
	detail := map[string]any{"channel": rel.Channel, "version": rel.Version, "sha256": rel.SHA256,
		"result": result, "chip": chip, "mac": mac}
	if problem != "" {
		detail["error"] = problem
	}
	if err := store.Audit(r.Context(), s.db, sess.User.Actor(), "flash-device", p.Name, detail); err != nil {
		s.log.Error("recording a flashed device", "error", err.Error())
		http.Error(w, "the server failed", http.StatusInternalServerError)
		return
	}
	s.log.Info("device flashed", "product", p.Name, "channel", rel.Channel, "version", rel.Version,
		"result", result, "chip", chip, "mac", mac, "by", sess.User.Actor())
	w.WriteHeader(http.StatusNoContent)
}

// printable reports whether s is text without control characters.
func printable(s string) bool {
	for _, c := range s {
		if c < 0x20 || c == 0x7F {
			return false
		}
	}
	return true
}
