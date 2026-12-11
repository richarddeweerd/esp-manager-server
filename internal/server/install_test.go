package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/richarddeweerd/esp-manager-server/internal/store"
)

// s3Factory returns a real ESP32-S3 app (its first 4 KiB) and a factory image holding it, from the
// factory package's test data.
func s3Factory(t *testing.T) (app, factory []byte) {
	t.Helper()
	head, err := os.ReadFile(filepath.Join("..", "factory", "testdata", "head-esp32s3.bin"))
	if err != nil {
		t.Fatal(err)
	}
	app, err = os.ReadFile(filepath.Join("..", "factory", "testdata", "app-esp32s3.bin"))
	if err != nil {
		t.Fatal(err)
	}
	return app, append(bytes.Clone(head), app...)
}

func shaHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// uploadSigned sends a Manifest as it is, with the image and, when not nil, a factory image.
func (f *uploadFixture) uploadSigned(r *release, manifest []byte, channel string, factory []byte) *httptest.ResponseRecorder {
	parts := []part{{"channel", channel}, {"manifest", string(manifest)}, {"image", string(r.image)}}
	if factory != nil {
		parts = append(parts, part{"factory", string(factory)})
	}
	return f.post("thermostat", f.key, parts...)
}

func TestAFactoryImageIsStoredWithItsRelease(t *testing.T) {
	f := newUploadFixture(t)
	app, factory := s3Factory(t)
	r := newRelease("1.0.0", string(app))
	body := f.expect(f.uploadSigned(r, r.signed(t, f.signer, "stable"), "stable", factory), http.StatusCreated, "")
	fi, _ := body["factory"].(map[string]any)
	if fi["chip"] != "ESP32-S3" || fi["sha256"] != shaHex(factory) || fi["size"] != float64(len(factory)) {
		t.Errorf("answer %v", body)
	}
	stored, err := os.ReadFile(f.s.imagePath("thermostat", shaHex(factory)))
	if err != nil || !bytes.Equal(stored, factory) {
		t.Errorf("the factory image wasn't stored: %v", err)
	}
	got, err := store.FactoryImageFor(context.Background(), f.s.db, f.product.ID, shaHex(app))
	if err != nil || got.SHA256 != shaHex(factory) || got.ChipID != 9 || got.FlashSize != 8<<20 {
		t.Errorf("stored %+v %v", got, err)
	}
	// Devices are never sent a factory image.
	if rec := get(f.s, "GET", "/thermostat/images/"+shaHex(factory)+".bin"); rec.Code != http.StatusNotFound {
		t.Errorf("devices can fetch the factory image: %d", rec.Code)
	}
	f.noIncomingFiles()
}

func TestFactoryImagesAreChecked(t *testing.T) {
	f := newUploadFixture(t)
	app, factory := s3Factory(t)
	r := newRelease("1.0.0", string(app))
	manifest := r.signed(t, f.signer, "stable")

	// The app image itself, sent as the factory image.
	f.expect(f.uploadSigned(r, manifest, "stable", app), http.StatusBadRequest, "factory-invalid")
	f.expect(f.uploadSigned(r, manifest, "stable", []byte{}), http.StatusBadRequest, "factory-invalid")

	// A factory image from another build.
	other := bytes.Clone(app)
	other[100] ^= 1
	r2 := newRelease("1.0.0", string(other))
	f.expect(f.uploadSigned(r2, r2.signed(t, f.signer, "stable"), "stable", factory), http.StatusBadRequest, "factory-mismatch")

	huge := make([]byte, f.s.cfg.MaxImageSize+maxFactoryExtra+1)
	f.expect(f.uploadSigned(r, manifest, "stable", huge), http.StatusRequestEntityTooLarge, "too-large")

	if f.current("stable") != "" {
		t.Error("a refused upload was published")
	}
	f.noIncomingFiles()
}

func TestAFactoryImageCanBeAddedLaterAndReplaced(t *testing.T) {
	f := newUploadFixture(t)
	app, factory := s3Factory(t)
	r := newRelease("1.0.0", string(app))
	manifest := r.signed(t, f.signer, "stable")
	f.expect(f.uploadSigned(r, manifest, "stable", nil), http.StatusCreated, "")

	// The same Manifest again, with the factory image: the release stays, the factory image is added.
	body := f.expect(f.uploadSigned(r, manifest, "stable", factory), http.StatusOK, "")
	if body["unchanged"] != true || body["factory"] == nil {
		t.Errorf("answer %v", body)
	}
	var added int
	f.s.db.QueryRow(`SELECT count(*) FROM audit_log WHERE action = 'add-factory-image'`).Scan(&added)
	if added != 1 {
		t.Errorf("%d add-factory-image entries in the audit log", added)
	}

	// Another factory image for the same app replaces it, and the old file goes.
	second := bytes.Clone(factory)
	second[0xF000] ^= 0xFF
	f.expect(f.uploadSigned(r, manifest, "stable", second), http.StatusOK, "")
	got, err := store.FactoryImageFor(context.Background(), f.s.db, f.product.ID, shaHex(app))
	if err != nil || got.SHA256 != shaHex(second) {
		t.Fatalf("stored %+v %v", got, err)
	}
	if _, err := os.Stat(f.s.imagePath("thermostat", shaHex(factory))); !os.IsNotExist(err) {
		t.Errorf("the replaced factory image is still there: %v", err)
	}
	if _, err := os.Stat(f.s.imagePath("thermostat", shaHex(second))); err != nil {
		t.Error(err)
	}
}

func TestTheInstallPage(t *testing.T) {
	f, b := newAdminFixture(t)
	app, factory := s3Factory(t)
	r := newRelease("1.0.0", string(app))
	f.expect(f.uploadSigned(r, r.signed(t, f.signer, "stable"), "stable", factory), http.StatusCreated, "")
	f.expect(f.upload(newRelease("2.0.0-beta.1", "no factory image"), "beta"), http.StatusCreated, "")

	// Not without a login.
	anon := newBrowser(t, f.s)
	for _, path := range []string{"/admin/products/thermostat/install/stable",
		"/admin/products/thermostat/factory/" + shaHex(app) + ".bin"} {
		if rec := anon.get(path); rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/login") {
			t.Errorf("%s without a login: %d %s", path, rec.Code, rec.Header().Get("Location"))
		}
	}

	b.login()
	product := b.get("/admin/products/thermostat").Body.String()
	if !strings.Contains(product, `href="/admin/products/thermostat/install/stable"`) ||
		strings.Contains(product, "/install/beta") {
		t.Errorf("install links:\n%s", product)
	}

	page := b.get("/admin/products/thermostat/install/stable")
	expectPage(t, page, http.StatusOK, `data-chip="ESP32-S3"`, `data-chip-id="9"`, `data-flash-size="8388608"`,
		`data-factory-sha256="`+shaHex(factory)+`"`, `data-factory-url="/admin/products/thermostat/factory/`+shaHex(app)+`.bin"`,
		`<script type="module" src="/static/install.js">`, "esptool-js "+esptoolJSVersion)
	csp := page.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self'") || !strings.Contains(csp, "connect-src 'self'") ||
		!strings.Contains(csp, "frame-ancestors 'none'") {
		t.Errorf("install page CSP %q", csp)
	}
	// Only the install page may run scripts.
	if csp := b.get("/admin/products/thermostat").Header().Get("Content-Security-Policy"); strings.Contains(csp, "script-src") {
		t.Errorf("product page CSP %q", csp)
	}
	expectPage(t, b.get("/admin/products/thermostat/install/beta"), http.StatusNotFound, "has no factory image")
	expectPage(t, b.get("/admin/products/thermostat/install/nightly"), http.StatusNotFound, "no channel nightly")

	file := b.get("/admin/products/thermostat/factory/" + shaHex(app) + ".bin")
	if file.Code != http.StatusOK || !bytes.Equal(file.Body.Bytes(), factory) || file.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("factory image: %d %s, %d bytes", file.Code, file.Header().Get("Cache-Control"), file.Body.Len())
	}
	for _, name := range []string{shaHex(factory), "nope", strings.Repeat("0", 64)} {
		if rec := b.get("/admin/products/thermostat/factory/" + name + ".bin"); rec.Code != http.StatusNotFound {
			t.Errorf("factory/%s: %d", name, rec.Code)
		}
	}
}

func TestTheInstallPageRecordsWhatItDid(t *testing.T) {
	f, b := newAdminFixture(t)
	app, factory := s3Factory(t)
	r := newRelease("1.0.0", string(app))
	f.expect(f.uploadSigned(r, r.signed(t, f.signer, "stable"), "stable", factory), http.StatusCreated, "")
	b.login()
	rel, err := store.ServedRelease(context.Background(), f.s.db, f.product.ID, "stable")
	if err != nil {
		t.Fatal(err)
	}
	path := "/admin/products/thermostat/releases/" + strconv.FormatInt(rel.ID, 10) + "/flashed"

	b.get("/admin/products/thermostat/install/stable")
	rec := b.post(path, url.Values{"result": {"ok"}, "chip": {"ESP32-S3"}, "mac": {"AA:BB:CC:00:11:22"}})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	rec = b.post(path, url.Values{"result": {"failed"}, "chip": {"ESP32"}, "error": {"This board is an ESP32."}})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if n := auditCount(t, f.s, "flash-device", localActor); n != 2 {
		t.Fatalf("%d flash-device entries", n)
	}
	var detail string
	f.s.db.QueryRow(`SELECT detail FROM audit_log WHERE action = 'flash-device' ORDER BY id LIMIT 1`).Scan(&detail)
	for _, want := range []string{`"mac":"aa:bb:cc:00:11:22"`, `"result":"ok"`, `"version":"1.0.0"`, `"chip":"ESP32-S3"`} {
		if !strings.Contains(detail, want) {
			t.Errorf("detail %s lacks %s", detail, want)
		}
	}

	for name, v := range map[string]url.Values{
		"a result that isn't ok or failed": {"result": {"maybe"}},
		"a MAC that isn't one":             {"result": {"ok"}, "mac": {"aa:bb"}},
		"a control character":              {"result": {"failed"}, "error": {"line\nbreak"}},
	} {
		if rec := b.post(path, v); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, rec.Code)
		}
	}
	if rec := b.post(path, url.Values{"result": {"ok"}, "csrf": {"forged"}}); rec.Code != http.StatusForbidden {
		t.Errorf("without the CSRF token: %d", rec.Code)
	}
	if rec := b.post("/admin/products/thermostat/releases/999/flashed", url.Values{"result": {"ok"}}); rec.Code != http.StatusNotFound {
		t.Errorf("an unknown release: %d", rec.Code)
	}
	if n := auditCount(t, f.s, "flash-device", localActor); n != 2 {
		t.Errorf("%d flash-device entries after refused ones", n)
	}
}

func TestTheInstallScriptsAreServed(t *testing.T) {
	s, _ := newServer(t)
	for _, path := range []string{"/static/install.js", "/static/esptool-js/bundle.js"} {
		rec := get(s, "GET", path)
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "text/javascript; charset=utf-8" {
			t.Errorf("%s: %d %s", path, rec.Code, rec.Header().Get("Content-Type"))
		}
	}
	// The vendored esptool-js is the one scripts/update-esptool-js.sh checked.
	if sum := shaHex(get(s, "GET", "/static/esptool-js/bundle.js").Body.Bytes()); sum != esptoolJSSHA256 {
		t.Errorf("bundle.js has SHA-256 %s; esptool.go says %s", sum, esptoolJSSHA256)
	}
}

func TestDeletingAReleaseRemovesItsFactoryImage(t *testing.T) {
	f, b := newAdminFixture(t)
	app, factory := s3Factory(t)
	r := newRelease("1.0.0", string(app))
	f.expect(f.uploadSigned(r, r.signed(t, f.signer, "stable"), "stable", factory), http.StatusCreated, "")
	f.expect(f.upload(newRelease("1.1.0", "next"), "stable"), http.StatusCreated, "")
	b.login()
	ids := releaseIDs(t, b)
	if len(ids["1.0.0"]) != 1 {
		t.Fatalf("release ids %v", ids)
	}
	expectPage(t, b.get("/admin/products/thermostat/releases/"+ids["1.0.0"][0]), http.StatusOK,
		shaHex(factory), "ESP32-S3", "and its image and factory image")
	expectRedirect(t, b.post("/admin/products/thermostat/releases/"+ids["1.0.0"][0]+"/delete",
		url.Values{"confirm": {"1"}}), "/admin/products/thermostat")
	for _, sha := range []string{shaHex(app), shaHex(factory)} {
		if _, err := os.Stat(f.s.imagePath("thermostat", sha)); !os.IsNotExist(err) {
			t.Errorf("%s is still there: %v", sha, err)
		}
	}
	if _, err := store.FactoryImageFor(context.Background(), f.s.db, f.product.ID, shaHex(app)); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the factory image is still in the database: %v", err)
	}
}

func TestTheSweepKeepsFactoryImages(t *testing.T) {
	f := newUploadFixture(t)
	app, factory := s3Factory(t)
	r := newRelease("1.0.0", string(app))
	f.expect(f.uploadSigned(r, r.signed(t, f.signer, "stable"), "stable", factory), http.StatusCreated, "")
	file := f.s.imagePath("thermostat", shaHex(factory))
	at := time.Now().Add(-2 * time.Hour)
	os.Chtimes(file, at, at)
	f.s.sweep(context.Background(), time.Now())
	if _, err := os.Stat(file); err != nil {
		t.Errorf("the sweep removed a factory image: %v", err)
	}
}
