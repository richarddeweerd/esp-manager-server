package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"mime/multipart"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/richarddeweerd/esp-manager-server/internal/manifest"
	"github.com/richarddeweerd/esp-manager-server/internal/store"
)

type uploadFixture struct {
	t       *testing.T
	s       *Server
	product *store.Product
	signer  *ecdsa.PrivateKey
	key     string // an API key for every channel of thermostat
	logs    *bytes.Buffer
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func publicPEM(t *testing.T, k *ecdsa.PrivateKey) string {
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func newUploadFixture(t *testing.T) *uploadFixture {
	t.Helper()
	s, logs := newServer(t)
	s.cfg.DataDir = t.TempDir()
	s.cfg.MaxImageSize = 64 << 10
	f := &uploadFixture{t: t, s: s, signer: newKey(t), logs: logs}
	var err error
	if f.product, err = store.CreateProduct(context.Background(), s.db, "thermostat", publicPEM(t, f.signer)); err != nil {
		t.Fatal(err)
	}
	f.key = f.newAPIKey("ci", nil)
	return f
}

func (f *uploadFixture) newAPIKey(name string, channels []string) string {
	key, _, err := store.CreateAPIKey(context.Background(), f.s.db, store.ProductKeys(f.product), name, strings.Join(channels, ","), "test")
	if err != nil {
		f.t.Fatal(err)
	}
	return key
}

// release is an image and the fields of its Manifest.
type release struct {
	image  []byte
	fields map[string]any
}

func newRelease(version string, image string) *release {
	b := []byte(image)
	sum := sha256.Sum256(b)
	return &release{image: b, fields: map[string]any{
		"version": version, "url": "firmware-" + version + ".bin", "size": len(b),
		"sha256": hex.EncodeToString(sum[:]), "notes": "Release " + version,
	}}
}

// signed returns the Manifest signed for channel with key, as sign-firmware.py writes it.
func (r *release) signed(t *testing.T, key *ecdsa.PrivateKey, channel string) []byte {
	t.Helper()
	fields := map[string]any{}
	for k, v := range r.fields {
		fields[k] = v
	}
	delete(fields, "manifestSignature")
	raw, _ := json.Marshal(fields)
	m, err := manifest.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(m.Statement(channel))
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	fields["manifestSignature"] = base64.StdEncoding.EncodeToString(sig)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	enc.Encode(fields)
	return buf.Bytes()
}

type part struct{ name, value string }

// post sends the parts as a multipart upload with the API key.
func (f *uploadFixture) post(product, key string, parts ...part) *httptest.ResponseRecorder {
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for _, p := range parts {
		if p.name == "image" || p.name == "manifest" || p.name == "factory" {
			w, _ := mw.CreateFormFile(p.name, p.name)
			w.Write([]byte(p.value))
		} else {
			mw.WriteField(p.name, p.value)
		}
	}
	mw.Close()
	r := httptest.NewRequest("POST", "/api/v1/products/"+product+"/releases", &body)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	if key != "" {
		r.Header.Set("Authorization", "Bearer "+key)
	}
	rec := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(rec, r)
	return rec
}

// upload publishes r on channel, signed with the product's key.
func (f *uploadFixture) upload(r *release, channel string) *httptest.ResponseRecorder {
	return f.post("thermostat", f.key, part{"channel", channel},
		part{"manifest", string(r.signed(f.t, f.signer, channel))}, part{"image", string(r.image)})
}

func (f *uploadFixture) expect(rec *httptest.ResponseRecorder, status int, code string) map[string]any {
	f.t.Helper()
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		f.t.Fatalf("answer isn't JSON: %d %s", rec.Code, rec.Body)
	}
	if rec.Code != status || (code != "" && body["error"] != code) {
		f.t.Fatalf("got %d %v, want %d %s", rec.Code, body, status, code)
	}
	if rec.Header().Get("Content-Type") != "application/json" {
		f.t.Errorf("Content-Type %q", rec.Header().Get("Content-Type"))
	}
	return body
}

// current returns the version a channel serves, or "" for a 404.
func (f *uploadFixture) current(channel string) string {
	rec := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/thermostat/"+channel+".json", nil))
	if rec.Code == 404 {
		return ""
	}
	var m map[string]any
	json.Unmarshal(rec.Body.Bytes(), &m)
	return fmt.Sprint(m["version"])
}

func (f *uploadFixture) noIncomingFiles() {
	f.t.Helper()
	entries, _ := os.ReadDir(filepath.Join(f.s.cfg.DataDir, "images", ".incoming"))
	if len(entries) > 0 {
		f.t.Errorf("%d temporary files left behind", len(entries))
	}
}

func TestAnUploadBecomesCurrent(t *testing.T) {
	f := newUploadFixture(t)
	r := newRelease("1.0.0", "image one")
	body := f.expect(f.upload(r, "stable"), 201, "")
	if body["version"] != "1.0.0" || body["channel"] != "stable" || body["sha256"] != r.fields["sha256"] ||
		body["downgrade"] != false || body["previous"] != nil {
		t.Errorf("answer %v", body)
	}
	if f.current("stable") != "1.0.0" {
		t.Error("1.0.0 isn't current")
	}
	img := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(img, httptest.NewRequest("GET", "/thermostat/images/"+r.fields["sha256"].(string)+".bin", nil))
	if img.Code != 200 || img.Body.String() != "image one" {
		t.Errorf("image: %d %q", img.Code, img.Body)
	}

	body = f.expect(f.upload(newRelease("1.1.0", "image two"), "stable"), 201, "")
	if body["previous"] != "1.0.0" || f.current("stable") != "1.1.0" {
		t.Errorf("after 1.1.0: %v, current %s", body, f.current("stable"))
	}
	f.noIncomingFiles()

	var actors, actions []string
	rows, _ := f.s.db.Query(`SELECT actor, action FROM audit_log ORDER BY id`)
	for rows.Next() {
		var a, b string
		rows.Scan(&a, &b)
		actors, actions = append(actors, a), append(actions, b)
	}
	rows.Close()
	if strings.Join(actions, ",") != "create-key,upload,upload" || !strings.HasSuffix(actors[1], "(ci)") {
		t.Errorf("audit log %v %v", actors, actions)
	}
	var used *int64
	f.s.db.QueryRow(`SELECT last_used_at FROM api_keys`).Scan(&used)
	if used == nil {
		t.Error("the key's last use isn't recorded")
	}
}

func TestTheSameUploadAgainChangesNothing(t *testing.T) {
	f := newUploadFixture(t)
	r := newRelease("1.0.0", "image one")
	m := string(r.signed(t, f.signer, "stable"))
	f.expect(f.post("thermostat", f.key, part{"channel", "stable"}, part{"manifest", m}, part{"image", string(r.image)}), 201, "")
	body := f.expect(f.post("thermostat", f.key, part{"channel", "stable"}, part{"manifest", m}, part{"image", string(r.image)}), 200, "")
	if body["unchanged"] != true {
		t.Errorf("answer %v", body)
	}
	f.noIncomingFiles()
}

func TestPromotionNeedsNoImage(t *testing.T) {
	f := newUploadFixture(t)
	r := newRelease("2.0.0", "the image")
	f.expect(f.upload(r, "beta"), 201, "")
	f.expect(f.post("thermostat", f.key, part{"channel", "stable"},
		part{"manifest", string(r.signed(t, f.signer, "stable"))}), 201, "")
	if f.current("stable") != "2.0.0" || f.current("beta") != "2.0.0" {
		t.Error("the promotion isn't current on both channels")
	}
	var images int
	f.s.db.QueryRow(`SELECT count(*) FROM images`).Scan(&images)
	if images != 1 {
		t.Errorf("%d images stored, want 1", images)
	}
	// Without an image the server doesn't have yet:
	f.expect(f.post("thermostat", f.key, part{"channel", "stable"},
		part{"manifest", string(newRelease("2.1.0", "new").signed(t, f.signer, "stable"))}), 400, "image-missing")
}

func TestAuthorisation(t *testing.T) {
	f := newUploadFixture(t)
	r := newRelease("1.0.0", "image")
	m := string(r.signed(t, f.signer, "stable"))
	parts := []part{{"channel", "stable"}, {"manifest", m}, {"image", string(r.image)}}

	f.expect(f.post("thermostat", "", parts...), 401, "unauthorized")
	f.expect(f.post("thermostat", "espms_000000000000_"+strings.Repeat("0", 64), parts...), 401, "unauthorized")
	f.expect(f.post("thermostat", f.key+"0", parts...), 401, "unauthorized")
	f.expect(f.post("thermostat", f.key[:len(f.key)-1]+"x", parts...), 401, "unauthorized")

	heater, err := store.CreateProduct(context.Background(), f.s.db, "heater", publicPEM(t, newKey(t)))
	if err != nil {
		t.Fatal(err)
	}
	heaterKey, _, _ := store.CreateAPIKey(context.Background(), f.s.db, store.ProductKeys(heater), "heater ci", "", "test")
	f.expect(f.post("thermostat", heaterKey, parts...), 403, "forbidden")
	f.expect(f.post("heater", f.key, parts...), 403, "forbidden")

	betaOnly := f.newAPIKey("beta only", []string{"beta", "nightly"})
	f.expect(f.post("thermostat", betaOnly, parts...), 403, "forbidden")

	revoked, _, _ := store.CreateAPIKey(context.Background(), f.s.db, store.ProductKeys(f.product), "old", "", "test")
	if err := store.RevokeAPIKey(context.Background(), f.s.db, nil, revoked, "test"); err != nil {
		t.Fatal(err)
	}
	f.expect(f.post("thermostat", revoked, parts...), 401, "unauthorized")

	if f.current("stable") != "" {
		t.Error("a refused upload became current")
	}
	f.expect(f.post("thermostat", betaOnly, part{"channel", "beta"},
		part{"manifest", string(r.signed(t, f.signer, "beta"))}, part{"image", string(r.image)}), 201, "")
}

func TestRefusedUploadsNeverBecomeCurrent(t *testing.T) {
	f := newUploadFixture(t)
	f.expect(f.upload(newRelease("1.0.0", "current image"), "stable"), 201, "")
	other := newKey(t)

	good := newRelease("1.1.0", "new image")
	goodManifest := string(good.signed(t, f.signer, "stable"))
	unsigned := newRelease("1.1.0", "new image")
	unsignedJSON, _ := json.Marshal(unsigned.fields)
	tampered := strings.Replace(goodManifest, "Release 1.1.0", "Release 1.1.0, tampered", 1)
	bigImage := newRelease("1.1.0", strings.Repeat("x", 64<<10+1))
	saysBig := newRelease("1.1.0", "new image")
	saysBig.fields["size"] = 64<<10 + 1
	withNotes := func(n string) *release { r := newRelease("1.1.0", "new image"); r.fields["notes"] = n; return r }

	for _, tc := range []struct {
		name   string
		parts  []part
		status int
		code   string
	}{
		{"not multipart", nil, 400, "form-invalid"},
		{"unknown field", []part{{"channel", "stable"}, {"colour", "blue"}}, 400, "form-invalid"},
		{"two channels", []part{{"channel", "stable"}, {"channel", "beta"}}, 400, "form-invalid"},
		{"no channel", []part{{"manifest", goodManifest}, {"image", "new image"}}, 400, "channel-invalid"},
		{"bad channel", []part{{"channel", "sta ble"}, {"manifest", goodManifest}}, 400, "channel-invalid"},
		{"no manifest", []part{{"channel", "stable"}, {"image", "new image"}}, 400, "manifest-invalid"},
		{"not JSON", []part{{"channel", "stable"}, {"manifest", "version: 1.1.0"}}, 400, "manifest-invalid"},
		{"repeated key", []part{{"channel", "stable"}, {"manifest", strings.Replace(goodManifest, "{", `{"version":"9.0.0",`, 1)}}, 400, "manifest-invalid"},
		{"bad version", []part{{"channel", "stable"}, {"manifest", string(newRelease("v1.1", "x").signed(t, f.signer, "stable"))}}, 400, "manifest-invalid"},
		{"long notes", []part{{"channel", "stable"}, {"manifest", string(withNotes(strings.Repeat("n", 1025)).signed(t, f.signer, "stable"))}}, 400, "manifest-invalid"},
		{"over 4 KB", []part{{"channel", "stable"}, {"manifest", strings.Replace(goodManifest, "{", `{"pad":"`+strings.Repeat("p", 4096)+`",`, 1)}}, 400, "manifest-invalid"},
		// Unsigned comes before the image check, even with no image.
		{"unsigned", []part{{"channel", "stable"}, {"manifest", string(unsignedJSON)}}, 400, "unsigned"},
		{"says too large", []part{{"channel", "stable"}, {"manifest", string(saysBig.signed(t, f.signer, "stable"))}}, 413, "too-large"},
		{"is too large", []part{{"channel", "stable"}, {"manifest", string(bigImage.signed(t, f.signer, "stable"))}, {"image", string(bigImage.image)}}, 413, "too-large"},
		{"wrong size", []part{{"channel", "stable"}, {"manifest", goodManifest}, {"image", "new image!"}}, 400, "image-mismatch"},
		{"wrong bytes", []part{{"channel", "stable"}, {"manifest", goodManifest}, {"image", "new imagf"}}, 400, "image-mismatch"},
		// The image check comes before the signature check.
		{"wrong image and key", []part{{"channel", "stable"}, {"manifest", string(good.signed(t, other, "stable"))}, {"image", "new imagf"}}, 400, "image-mismatch"},
		{"other channel", []part{{"channel", "stable"}, {"manifest", string(good.signed(t, f.signer, "beta"))}, {"image", "new image"}}, 400, "signature-invalid"},
		{"other key", []part{{"channel", "stable"}, {"manifest", string(good.signed(t, other, "stable"))}, {"image", "new image"}}, 400, "signature-invalid"},
		{"tampered notes", []part{{"channel", "stable"}, {"manifest", tampered}, {"image", "new image"}}, 400, "signature-invalid"},
		{"same version", []part{{"channel", "stable"}, {"manifest", string(newRelease("1.0.0", "other image").signed(t, f.signer, "stable"))}, {"image", "other image"}}, 409, "version-exists"},
		{"same precedence", []part{{"channel", "stable"}, {"manifest", string(newRelease("1.0.0+build.2", "other image").signed(t, f.signer, "stable"))}, {"image", "other image"}}, 409, "version-exists"},
		{"older", []part{{"channel", "stable"}, {"manifest", string(newRelease("0.9.0", "old image").signed(t, f.signer, "stable"))}, {"image", "old image"}}, 409, "older-than-current"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var rec *httptest.ResponseRecorder
			if tc.parts == nil {
				r := httptest.NewRequest("POST", "/api/v1/products/thermostat/releases", strings.NewReader(`{}`))
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set("Authorization", "Bearer "+f.key)
				rec = httptest.NewRecorder()
				f.s.Handler().ServeHTTP(rec, r)
			} else {
				rec = f.post("thermostat", f.key, tc.parts...)
			}
			body := f.expect(rec, tc.status, tc.code)
			if msg, _ := body["message"].(string); msg == "" {
				t.Error("no message")
			}
			if tc.code == "signature-invalid" && !strings.Contains(body["message"].(string), "channel stable") {
				t.Errorf("the message doesn't name the channel: %v", body["message"])
			}
			if v := f.current("stable"); v != "1.0.0" {
				t.Errorf("stable serves %s after a refused upload", v)
			}
			f.noIncomingFiles()
		})
	}
	var releases, images int
	f.s.db.QueryRow(`SELECT count(*) FROM releases`).Scan(&releases)
	f.s.db.QueryRow(`SELECT count(*) FROM images`).Scan(&images)
	files, _ := os.ReadDir(filepath.Join(f.s.cfg.DataDir, "images", "thermostat"))
	if releases != 1 || images != 1 || len(files) != 1 {
		t.Errorf("%d releases, %d images, %d files after refusals; want 1 each", releases, images, len(files))
	}
}

func TestOlderVersionsNeedASignedDowngrade(t *testing.T) {
	f := newUploadFixture(t)
	f.expect(f.upload(newRelease("1.1.0", "broken"), "stable"), 201, "")
	back := newRelease("1.0.1", "fixed old")
	back.fields["downgradeFrom"] = "1.1.0"
	body := f.expect(f.upload(back, "stable"), 201, "")
	if body["downgrade"] != true || body["previous"] != "1.1.0" || f.current("stable") != "1.0.1" {
		t.Errorf("downgrade: %v, current %s", body, f.current("stable"))
	}
	// A downgrade that doesn't name what the channel serves (1.0.1 now) would be ignored by the
	// devices running it.
	elsewhere := newRelease("1.0.0", "older")
	elsewhere.fields["downgradeFrom"] = "1.1.0"
	f.expect(f.upload(elsewhere, "stable"), 409, "downgrade-not-from-current")
	if f.current("stable") != "1.0.1" {
		t.Errorf("a refused downgrade changed stable to %s", f.current("stable"))
	}
	// A version already in the history stays refused, even as a downgrade.
	again := newRelease("1.1.0", "broken again")
	f.expect(f.upload(again, "stable"), 409, "version-exists")
	// downgradeFrom must name newer versions.
	bad := newRelease("1.0.2", "x")
	bad.fields["downgradeFrom"] = "1.0.0"
	f.expect(f.upload(bad, "stable"), 400, "manifest-invalid")
}

func TestLegacySignatureIsKeptButNotChecked(t *testing.T) {
	f := newUploadFixture(t)
	r := newRelease("1.0.0", "image")
	r.fields["signature"] = "bm90IGEgc2lnbmF0dXJl"
	f.expect(f.upload(r, "stable"), 201, "")
	rec := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/thermostat/stable.json", nil))
	if !strings.Contains(rec.Body.String(), `"signature":"bm90IGEgc2lnbmF0dXJl"`) {
		t.Errorf("served %s", rec.Body)
	}
}

func TestUploadsAreLoggedWithoutTheKey(t *testing.T) {
	s, logs := newServer(t)
	f := &uploadFixture{t: t, s: s}
	s.cfg.DataDir = t.TempDir()
	f.post("thermostat", "espms_abcdefabcdef_"+strings.Repeat("a", 64), part{"channel", "stable"})
	if strings.Contains(logs.String(), strings.Repeat("a", 64)) {
		t.Errorf("the log shows the key: %s", logs)
	}
}

// Every Manifest sign-firmware.py wrote for internal/manifest's tests is accepted on the channel
// it's signed for, and refused on another.
func TestTheSigningScriptsReleasesAreAccepted(t *testing.T) {
	dir := filepath.Join("..", "manifest", "testdata")
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	s, _ := newServer(t)
	s.cfg.DataDir = t.TempDir()
	f := &uploadFixture{t: t, s: s}
	for _, line := range strings.Split(strings.TrimSpace(string(read("cases.txt"))), "\n") {
		name, channel, _ := strings.Cut(line, " ")
		manifestText, image := string(read(name+".json")), string(read(name+".bin"))
		// One product each, since their versions don't follow each other.
		var err error
		if f.product, err = store.CreateProduct(context.Background(), s.db, name, string(read("public.pem"))); err != nil {
			t.Fatal(err)
		}
		f.key = f.newAPIKey("ci", nil)
		f.expect(f.post(name, f.key, part{"channel", channel + "x"}, part{"manifest", manifestText},
			part{"image", image}), 400, "signature-invalid")
		f.expect(f.post(name, f.key, part{"channel", channel}, part{"manifest", manifestText},
			part{"image", image}), 201, "")
	}
}
