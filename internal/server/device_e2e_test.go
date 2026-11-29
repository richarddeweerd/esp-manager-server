package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/richarddeweerd/esp-manager-server/internal/store"
)

// A release signed by EspManager's sign-firmware.py (see testdata/signed/README.md), served the
// way it is in production behind a TLS proxy, and fetched the way an EspManager device fetches
// it: HTTPS only, no redirects, the token as a header, url resolved against the Manifest's URL,
// then the size, the SHA-256 and the signature over the Signed Statement checked.
func TestADeviceInstallsASignedReleaseThroughATLSProxy(t *testing.T) {
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join("testdata", "signed", name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	image, manifest, statement, publicPEM := read("firmware.bin"), read("stable.json"),
		read("statement.txt"), read("public.pem")

	s, _ := newServer(t)
	s.cfg.DataDir = t.TempDir()
	s.cfg.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	ctx := context.Background()
	p, err := store.CreateProduct(ctx, s.db, "thermostat", string(publicPEM))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetDeviceToken(ctx, s.db, p.ID, "device-token-1"); err != nil {
		t.Fatal(err)
	}
	f := &fixture{s: s, product: p}
	sha := publishStored(t, f, "stable", "1.2.0", image, string(manifest))

	// The server in proxy mode, plain HTTP, behind a reverse proxy that does TLS.
	backend := httptest.NewServer(s.Handler())
	defer backend.Close()
	target, _ := url.Parse(backend.URL)
	proxy := httptest.NewTLSServer(httputil.NewSingleHostReverseProxy(target))
	defer proxy.Close()

	device := proxy.Client()
	device.CheckRedirect = func(*http.Request, []*http.Request) error {
		return errors.New("devices don't follow redirects to the image")
	}
	fetch := func(u string) ([]byte, *http.Response) {
		t.Helper()
		if !strings.HasPrefix(u, "https://") {
			t.Fatalf("a device only fetches https://, not %s", u)
		}
		req, _ := http.NewRequest("GET", u, nil)
		req.Header.Set("Authorization", "Bearer device-token-1")
		resp, err := device.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 {
			t.Fatalf("GET %s: %s %s", u, resp.Status, body)
		}
		if len(resp.Header.Values("Set-Cookie")) > 0 {
			t.Errorf("GET %s sets a cookie", u)
		}
		return body, resp
	}

	// esp.updates().setServer(proxy.URL + "/thermostat/"), channel stable.
	manifestURL := proxy.URL + "/thermostat/stable.json"
	body, _ := fetch(manifestURL)
	if len(body) > 4096 {
		t.Errorf("the Manifest is %d bytes; devices read at most 4096", len(body))
	}
	var m struct {
		Version, URL, SHA256, MinimumVersion, Notes, ManifestSignature string
		Size                                                           int64
	}
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatal(err)
	}
	rel, err := url.Parse(m.URL)
	if err != nil {
		t.Fatal(err)
	}
	base, _ := url.Parse(manifestURL)
	imageURL := base.ResolveReference(rel).String()
	if imageURL != proxy.URL+"/thermostat/images/"+sha+".bin" {
		t.Errorf("the image resolves to %s", imageURL)
	}

	// The signature is checked right after the fetch, before downloading.
	if got := signedStatement(m.Version, m.Size, m.SHA256, "stable", m.MinimumVersion, m.Notes); got != string(statement) {
		t.Fatalf("the served Manifest gives another Signed Statement:\n%q\nwant\n%q", got, statement)
	}
	verify(t, publicPEM, statement, m.ManifestSignature)

	downloaded, resp := fetch(imageURL)
	if int64(len(downloaded)) != m.Size || resp.ContentLength != m.Size {
		t.Errorf("downloaded %d bytes (Content-Length %d), the Manifest says %d", len(downloaded), resp.ContentLength, m.Size)
	}
	sum := sha256.Sum256(downloaded)
	if hex.EncodeToString(sum[:]) != m.SHA256 {
		t.Error("the image doesn't have the Manifest's SHA-256")
	}
}

// publishStored is fixture.publish with a Manifest given as uploaded.
func publishStored(t *testing.T, f *fixture, channel, version string, image []byte, manifest string) string {
	t.Helper()
	sum := sha256.Sum256(image)
	sha := hex.EncodeToString(sum[:])
	path := f.s.imagePath(f.product.Name, sha)
	os.MkdirAll(filepath.Dir(path), 0o700)
	if err := os.WriteFile(path, image, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO images (product_id, sha256, size, created_at) VALUES (?, ?, ?, 1)`, []any{f.product.ID, sha, len(image)}},
		{`INSERT INTO releases (product_id, channel, version, sha256, manifest, uploaded_by, uploaded_at)
			VALUES (?, ?, ?, ?, ?, 'test', 1)`, []any{f.product.ID, channel, version, sha, manifest}},
		{`INSERT INTO channels (product_id, name, current_release_id, changed_at) VALUES (?, ?, last_insert_rowid(), 1)`,
			[]any{f.product.ID, channel}},
	} {
		if _, err := f.s.db.Exec(q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	return sha
}

// signedStatement is the espmgr-manifest-v1 Signed Statement, as the device builds it, for a
// Manifest without downgradeFrom.
func signedStatement(version string, size int64, sha, channel, minimumVersion, notes string) string {
	return fmt.Sprintf("espmgr-manifest-v1\nversion:%s\nsize:%d\nsha256:%s\nchannel:%s\nminimumVersion:%s\ndowngradeFrom:\nnotes:%d\n%s\n",
		version, size, sha, channel, minimumVersion, len(notes), notes)
}

func verify(t *testing.T, publicPEM, statement []byte, signature string) {
	t.Helper()
	block, _ := pem.Decode(publicPEM)
	if block == nil {
		t.Fatal("public.pem isn't PEM")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := base64.StdEncoding.DecodeString(signature)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(statement)
	if !ecdsa.VerifyASN1(key.(*ecdsa.PublicKey), digest[:], sig) {
		t.Error("manifestSignature doesn't verify with the product's Public Key")
	}
}
