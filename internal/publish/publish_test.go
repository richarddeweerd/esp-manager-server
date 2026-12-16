package publish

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
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/richarddeweerd/esp-manager-server/internal/images"
	"github.com/richarddeweerd/esp-manager-server/internal/manifest"
	"github.com/richarddeweerd/esp-manager-server/internal/store"
)

var ctx = context.Background()

// memLibrary keeps placed images in memory.
type memLibrary struct {
	sync.Mutex
	files   map[string]bool
	removed []string
}

func (l *memLibrary) Place(product, sha string, f *images.File) error {
	if f == nil {
		if !l.files[product+"/"+sha] {
			return errors.New("missing " + sha)
		}
		return nil
	}
	l.files[product+"/"+sha] = true
	f.Discard()
	return nil
}

func (l *memLibrary) Remove(product, sha string) error {
	delete(l.files, product+"/"+sha)
	l.removed = append(l.removed, sha)
	return nil
}

type fixture struct {
	t       *testing.T
	p       *Publisher
	lib     *memLibrary
	product *store.Product
	signer  *ecdsa.PrivateKey
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "server.db"), "wal")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	signer, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&signer.PublicKey)
	product, err := store.CreateProduct(ctx, db, "thermostat", string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), 0, "test")
	if err != nil {
		t.Fatal(err)
	}
	lib := &memLibrary{files: map[string]bool{}}
	return &fixture{t: t, p: &Publisher{DB: db, Images: lib, MaxImageSize: 1 << 16}, lib: lib, product: product, signer: signer}
}

// manifest returns a Manifest for image, signed for channel, with extra fields.
func (f *fixture) manifest(version, image, channel string, extra map[string]any) []byte {
	sum := sha256.Sum256([]byte(image))
	fields := map[string]any{"version": version, "url": "fw.bin", "size": len(image), "sha256": hex.EncodeToString(sum[:])}
	for k, v := range extra {
		fields[k] = v
	}
	raw, _ := json.Marshal(fields)
	m, err := manifest.Parse(raw)
	if err != nil {
		f.t.Fatal(err)
	}
	digest := sha256.Sum256(m.Statement(channel))
	sig, _ := ecdsa.SignASN1(rand.Reader, f.signer, digest[:])
	fields["manifestSignature"] = base64.StdEncoding.EncodeToString(sig)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.Encode(fields)
	return buf.Bytes()
}

// file makes an uploaded file holding content.
func (f *fixture) file(content string) *images.File {
	tmp, err := os.CreateTemp(f.t.TempDir(), "upload")
	if err != nil {
		f.t.Fatal(err)
	}
	tmp.WriteString(content)
	sum := sha256.Sum256([]byte(content))
	return &images.File{Temp: tmp, Size: int64(len(content)), SHA256: hex.EncodeToString(sum[:])}
}

func (f *fixture) publish(channel, version, image string, extra map[string]any, withImage bool) (*Result, error) {
	u := Upload{Product: f.product, Channel: channel, Manifest: f.manifest(version, image, channel, extra), Actor: "test"}
	if withImage {
		u.Image = f.file(image)
	}
	return f.p.Publish(ctx, u)
}

func refusal(t *testing.T, err error, code string) {
	t.Helper()
	var r *Refusal
	if !errors.As(err, &r) || r.Code != code {
		t.Fatalf("got %v, want a %s refusal", err, code)
	}
}

func TestPublishingAndTheChannelsVersion(t *testing.T) {
	f := newFixture(t)
	first := f.manifest("1.0.0", "one", "stable", nil)
	res, err := f.p.Publish(ctx, Upload{Product: f.product, Channel: "stable", Manifest: first, Image: f.file("one")})
	if err != nil || res.Unchanged || res.Previous != "" || res.Version != "1.0.0" || !f.lib.files["thermostat/"+res.SHA256] {
		t.Fatalf("first release: %+v %v", res, err)
	}
	// The same Manifest again changes nothing.
	res, err = f.p.Publish(ctx, Upload{Product: f.product, Channel: "stable", Manifest: first})
	if err != nil || !res.Unchanged {
		t.Fatalf("the same Manifest again: %+v %v", res, err)
	}
	_, err = f.p.Publish(ctx, Upload{Product: f.product, Channel: "stable"})
	refusal(t, err, "manifest-invalid")

	res, err = f.publish("stable", "1.1.0", "two", nil, true)
	if err != nil || res.Previous != "1.0.0" {
		t.Fatalf("newer: %+v %v", res, err)
	}
	_, err = f.publish("stable", "1.1.0", "two again", nil, true)
	refusal(t, err, "version-exists")
	_, err = f.publish("stable", "1.0.5", "older", nil, true)
	refusal(t, err, "older-than-current")
	_, err = f.publish("stable", "1.0.5", "older", map[string]any{"downgradeFrom": "1.0.9"}, true)
	refusal(t, err, "downgrade-not-from-current")
	res, err = f.publish("stable", "1.0.5", "older", map[string]any{"downgradeFrom": "1.1.0"}, true)
	if err != nil || !res.Downgrade || res.Previous != "1.1.0" {
		t.Fatalf("a downgrade: %+v %v", res, err)
	}

	// Promoting to another channel without sending the image again.
	res, err = f.publish("beta", "1.0.0", "one", nil, false)
	if err != nil || res.Channel != "beta" {
		t.Fatalf("promotion: %+v %v", res, err)
	}
	_, err = f.publish("beta", "3.0.0", "never sent", nil, false)
	refusal(t, err, "image-missing")
}

func TestPublishChecksInOrder(t *testing.T) {
	f := newFixture(t)
	_, err := f.p.Publish(ctx, Upload{Product: f.product, Channel: "no spaces", Manifest: []byte("{}")})
	refusal(t, err, "channel-invalid")
	_, err = f.p.Publish(ctx, Upload{Product: f.product, Channel: "stable", Manifest: []byte("{}"),
		Allows: func(c string) bool { return c == "beta" }})
	refusal(t, err, "forbidden")

	unsigned := []byte(`{"version":"1.0.0","url":"fw.bin","size":3,"sha256":"` + hex.EncodeToString(make([]byte, 32)) + `"}`)
	_, err = f.p.Publish(ctx, Upload{Product: f.product, Channel: "stable", Manifest: unsigned})
	refusal(t, err, "unsigned")

	m := f.manifest("1.0.0", "one", "stable", nil)
	_, err = f.p.Publish(ctx, Upload{Product: f.product, Channel: "stable", Manifest: m, Image: f.file("two")})
	refusal(t, err, "image-mismatch")
	// Signed for beta, sent to stable.
	_, err = f.publish("stable", "1.0.0", "one", nil, true)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.p.Publish(ctx, Upload{Product: f.product, Channel: "stable", Manifest: f.manifest("1.2.0", "x", "beta", nil), Image: f.file("x")})
	refusal(t, err, "signature-invalid")
	_, err = f.p.Publish(ctx, Upload{Product: f.product, Channel: "stable", Manifest: m, Image: f.file("one"), Factory: f.file("not a factory image")})
	refusal(t, err, "factory-invalid")

	// Without a key in effect nothing is published.
	bare, _ := store.CreateProduct(ctx, f.p.DB, "bare", "", 0, "test")
	_, err = f.p.Publish(ctx, Upload{Product: bare, Channel: "stable", Manifest: m, Image: f.file("one")})
	refusal(t, err, "no-public-key")

	big := Upload{Product: f.product, Channel: "stable", Manifest: f.manifest("2.0.0", string(make([]byte, 1<<16+1)), "stable", nil)}
	_, err = f.p.Publish(ctx, big)
	refusal(t, err, "too-large")
}
