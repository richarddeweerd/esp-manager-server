package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/richarddeweerd/esp-manager-server/internal/store"
)

// fixture is a server with product thermostat, whose stable channel serves 1.2.0.
type fixture struct {
	s       *Server
	product *store.Product
	image   []byte
	sha     string
}

const storedManifest = `{"version":"1.2.0","url":"https://build.example.com/out/firmware-1.2.0.bin",` +
	`"size":%d,"sha256":"%s","manifestSignature":"MEUCIQ==","signature":"MEQCIA==",` +
	`"minimumVersion":"1.0.0","notes":"Fixes <b>things</b> & \"quotes\" — ünïcode"}`

func newFixture(t *testing.T) *fixture {
	t.Helper()
	s, _ := newServer(t)
	ctx := context.Background()
	p, err := store.CreateProduct(ctx, s.db, "thermostat", testPublicKey(t), 0, "test")
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{s: s, product: p, image: []byte(strings.Repeat("firmware image ", 1000))}
	sum := sha256.Sum256(f.image)
	f.sha = hex.EncodeToString(sum[:])
	f.publish(t, "stable", "1.2.0", f.image)
	return f
}

// publish stores an image and makes a release of it current on channel, as #3's uploads will.
func (f *fixture) publish(t *testing.T, channel, version string, image []byte) string {
	t.Helper()
	sum := sha256.Sum256(image)
	sha := hex.EncodeToString(sum[:])
	dir := filepath.Join(f.s.cfg.DataDir, "images", f.product.Name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, sha+".bin"), image, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := strings.Replace(storedManifest, "1.2.0", version, 1)
	manifest = strings.Replace(manifest, "%d", strconv.Itoa(len(image)), 1)
	manifest = strings.Replace(manifest, "%s", sha, 1)
	db := f.s.db
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT OR IGNORE INTO images (product_id, sha256, size, created_at) VALUES (?, ?, ?, 1)`,
			[]any{f.product.ID, sha, len(image)}},
		{`INSERT INTO releases (product_id, channel, version, sha256, manifest, uploaded_by, uploaded_at)
			VALUES (?, ?, ?, ?, ?, 'test', 1)`, []any{f.product.ID, channel, version, sha, manifest}},
		{`INSERT INTO channels (product_id, name, current_release_id, changed_at)
			VALUES (?, ?, last_insert_rowid(), 1)
			ON CONFLICT DO UPDATE SET current_release_id = excluded.current_release_id`,
			[]any{f.product.ID, channel}},
	} {
		if _, err := db.Exec(q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	return sha
}

func (f *fixture) do(method, path string, header ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, nil)
	for i := 0; i+1 < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	rec := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(rec, r)
	return rec
}

// noRedirectsOrCookies checks what every device answer must not have.
func noRedirectsOrCookies(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code >= 300 && rec.Code < 400 {
		t.Errorf("a device route redirects: %d to %s", rec.Code, rec.Header().Get("Location"))
	}
	if c := rec.Header().Values("Set-Cookie"); len(c) > 0 {
		t.Errorf("a device route sets cookies: %q", c)
	}
}

func TestTheManifestNamesTheContentAddressedImage(t *testing.T) {
	f := newFixture(t)
	rec := f.do("GET", "/thermostat/stable.json")
	noRedirectsOrCookies(t, rec)
	if rec.Code != 200 {
		t.Fatalf("GET stable.json: %d %s", rec.Code, rec.Body)
	}
	h := rec.Header()
	if h.Get("Content-Type") != "application/json" || h.Get("Cache-Control") != "no-cache" ||
		h.Get("Content-Length") != strconv.Itoa(rec.Body.Len()) {
		t.Errorf("headers %v", h)
	}
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["url"] != "images/"+f.sha+".bin" {
		t.Errorf("url = %v", got["url"])
	}
	// Everything else is as uploaded, signatures included.
	var want map[string]any
	stored := strings.Replace(strings.Replace(storedManifest, "%d", strconv.Itoa(len(f.image)), 1), "%s", f.sha, 1)
	json.Unmarshal([]byte(stored), &want)
	delete(want, "url")
	delete(got, "url")
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %v, want %v", k, got[k], v)
		}
	}
	if len(got) != len(want) {
		t.Errorf("fields %v, want %v", got, want)
	}
	if !strings.Contains(rec.Body.String(), `Fixes <b>things</b> & \"quotes\" — ünïcode`) {
		t.Errorf("the notes were escaped: %s", rec.Body)
	}
}

func TestHeadOfTheManifest(t *testing.T) {
	f := newFixture(t)
	get, head := f.do("GET", "/thermostat/stable.json"), f.do("HEAD", "/thermostat/stable.json")
	if head.Code != 200 || head.Body.Len() != 0 || head.Header().Get("Content-Length") != strconv.Itoa(get.Body.Len()) {
		t.Errorf("HEAD: %d, %d bytes, Content-Length %s", head.Code, head.Body.Len(), head.Header().Get("Content-Length"))
	}
}

func TestTheManifestFollowsTheCurrentRelease(t *testing.T) {
	f := newFixture(t)
	newer := f.publish(t, "stable", "1.3.0", []byte("newer firmware"))
	body := f.do("GET", "/thermostat/stable.json").Body.String()
	if !strings.Contains(body, `"version":"1.3.0"`) || !strings.Contains(body, newer) {
		t.Errorf("stable.json after publishing 1.3.0: %s", body)
	}
	beta := f.publish(t, "beta", "2.0.0-beta.1", []byte("beta firmware"))
	if body := f.do("GET", "/thermostat/beta.json").Body.String(); !strings.Contains(body, beta) {
		t.Errorf("beta.json: %s", body)
	}
}

func TestNotFound(t *testing.T) {
	f := newFixture(t)
	for _, path := range []string{
		"/thermostat/beta.json",      // no release on this channel
		"/thermostat/stable",         // no .json
		"/thermostat/stable.JSON",    // case matters
		"/thermostat/sta%20ble.json", // not a channel name
		"/thermostat/" + strings.Repeat("a", 33) + ".json",
		"/heater/stable.json",     // no such product
		"/Thermostat/stable.json", // product names are lower case
		"/admin/stable.json",      // a reserved name is never a product
		"/thermostat/images/" + strings.Repeat("0", 64) + ".bin",
		"/thermostat/images/" + strings.ToUpper(f.sha) + ".bin",
		"/thermostat/images/" + f.sha,
		"/thermostat/images/" + f.sha[:63] + ".bin",
		"/thermostat/images/..%2f..%2fserver.db",
		"/thermostat/",
		"/",
	} {
		rec := f.do("GET", path)
		noRedirectsOrCookies(t, rec)
		if rec.Code != 404 {
			t.Errorf("GET %s: %d, want 404", path, rec.Code)
		}
	}
}

func TestAnImageIsOnlyServedForItsOwnProduct(t *testing.T) {
	f := newFixture(t)
	other, err := store.CreateProduct(context.Background(), f.s.db, "heater", testPublicKey(t), 0, "test")
	if err != nil {
		t.Fatal(err)
	}
	_ = other
	if rec := f.do("GET", "/heater/images/"+f.sha+".bin"); rec.Code != 404 {
		t.Errorf("thermostat's image under heater: %d", rec.Code)
	}
}

func TestTheImage(t *testing.T) {
	f := newFixture(t)
	path := "/thermostat/images/" + f.sha + ".bin"
	rec := f.do("GET", path)
	noRedirectsOrCookies(t, rec)
	if rec.Code != 200 || rec.Body.String() != string(f.image) {
		t.Fatalf("GET image: %d, %d bytes", rec.Code, rec.Body.Len())
	}
	h := rec.Header()
	if h.Get("Content-Length") != strconv.Itoa(len(f.image)) ||
		h.Get("Cache-Control") != "public, max-age=31536000, immutable" ||
		h.Get("Content-Type") != "application/octet-stream" || h.Get("ETag") != `"`+f.sha+`"` {
		t.Errorf("headers %v", h)
	}

	head := f.do("HEAD", path)
	if head.Code != 200 || head.Body.Len() != 0 || head.Header().Get("Content-Length") != strconv.Itoa(len(f.image)) {
		t.Errorf("HEAD: %d, %d bytes, %v", head.Code, head.Body.Len(), head.Header())
	}

	part := f.do("GET", path, "Range", "bytes=10-19")
	if part.Code != http.StatusPartialContent || part.Body.String() != string(f.image[10:20]) {
		t.Errorf("Range: %d %q", part.Code, part.Body.String())
	}

	if rec := f.do("GET", path, "If-None-Match", `"`+f.sha+`"`); rec.Code != http.StatusNotModified {
		t.Errorf("If-None-Match: %d", rec.Code)
	}
}

func TestAnImageMissingOnDiskIsAServerError(t *testing.T) {
	f := newFixture(t)
	os.Remove(f.s.imagePath("thermostat", f.sha))
	if rec := f.do("GET", "/thermostat/images/"+f.sha+".bin"); rec.Code != 500 {
		t.Errorf("missing file: %d", rec.Code)
	}
	f = newFixture(t)
	os.WriteFile(f.s.imagePath("thermostat", f.sha), []byte("truncated"), 0o600)
	if rec := f.do("GET", "/thermostat/images/"+f.sha+".bin"); rec.Code != 500 || strings.Contains(rec.Body.String(), "truncated") {
		t.Errorf("wrong size on disk: %d", rec.Code)
	}
}

func TestTheDeviceToken(t *testing.T) {
	f := newFixture(t)
	if err := store.SetDeviceToken(context.Background(), f.s.db, f.product, "s3cret-device-token", "test"); err != nil {
		t.Fatal(err)
	}
	var stored string
	f.s.db.QueryRow(`SELECT device_token_sha256 FROM products WHERE id = ?`, f.product.ID).Scan(&stored)
	if strings.Contains(stored, "s3cret") || len(stored) != 64 {
		t.Errorf("stored %q, want only the SHA-256", stored)
	}

	for _, path := range []string{"/thermostat/stable.json", "/thermostat/images/" + f.sha + ".bin"} {
		for _, auth := range []string{"", "Bearer", "Bearer wrong", "Basic czNjcmV0", "s3cret-device-token",
			"Bearer s3cret-device-tokenx"} {
			rec := f.do("GET", path, "Authorization", auth)
			noRedirectsOrCookies(t, rec)
			if rec.Code != 401 || rec.Header().Get("WWW-Authenticate") != `Bearer realm="thermostat"` {
				t.Errorf("GET %s with %q: %d %v", path, auth, rec.Code, rec.Header())
			}
		}
		for _, auth := range []string{"Bearer s3cret-device-token", "bearer s3cret-device-token"} {
			if rec := f.do("GET", path, "Authorization", auth); rec.Code != 200 {
				t.Errorf("GET %s with %q: %d", path, auth, rec.Code)
			} else if cc := rec.Header().Get("Cache-Control"); strings.Contains(cc, "public") {
				t.Errorf("GET %s behind a token may be kept by shared caches: %q", path, cc)
			}
		}
	}
	// An unknown channel is only revealed to devices with the token.
	if rec := f.do("GET", "/thermostat/beta.json"); rec.Code != 401 {
		t.Errorf("unknown channel without a token: %d", rec.Code)
	}

	if err := store.SetDeviceToken(context.Background(), f.s.db, f.product, "", "test"); err != nil {
		t.Fatal(err)
	}
	if rec := f.do("GET", "/thermostat/stable.json"); rec.Code != 200 {
		t.Errorf("after removing the token: %d", rec.Code)
	}
	if rec := f.do("GET", "/thermostat/images/"+f.sha+".bin"); rec.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" {
		t.Errorf("an image without a token: Cache-Control %q", rec.Header().Get("Cache-Control"))
	}
}

func TestDeviceRequestsAreLoggedWithoutTheToken(t *testing.T) {
	s, logs := newServer(t)
	f := &fixture{s: s}
	f.do("GET", "/thermostat/stable.json", "Authorization", "Bearer s3cret-device-token")
	if strings.Contains(logs.String(), "s3cret") {
		t.Errorf("the log shows the token: %s", logs)
	}
}

func TestProductNames(t *testing.T) {
	for _, ok := range []string{"thermostat", "a", "x-1", strings.Repeat("a", 32)} {
		if err := store.CheckProductName(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "Thermostat", "a_b", "a.b", "a/b", strings.Repeat("a", 33),
		"admin", "api", "login", "oidc", "static", "healthz"} {
		if err := store.CheckProductName(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := store.CreateProduct(context.Background(), newFixture(t).s.db, "api", testPublicKey(t), 0, "test"); err == nil {
		t.Error("a product called api was created")
	}
}

// testPublicKey is the Public Key of EspManager's test-only signing key.
func testPublicKey(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "signed", "public.pem"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
