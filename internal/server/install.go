package server

import (
	"errors"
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
	// FactoryURL is where the page fetches the factory image.
	FactoryURL     string
	EsptoolVersion string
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
			EsptoolVersion: esptoolJSVersion}}); err != nil {
		s.log.Error("rendering a page", "page", "install", "error", err.Error())
		http.Error(w, "the page failed to render", http.StatusInternalServerError)
		return
	}
	pageHeaders(w)
	h := w.Header()
	h.Set("Content-Security-Policy", installPolicy)
	h.Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(buf.String()))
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
	f, err := os.Open(s.imagePath(p.Name, fi.SHA256))
	if err != nil {
		s.pageError(w, r, sess, err)
		return
	}
	defer f.Close()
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
