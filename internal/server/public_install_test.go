package server

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/richarddeweerd/esp-manager-server/internal/store"
)

var installLink = regexp.MustCompile(`/install/([0-9a-f]{32})`)

// publicLink switches the public install page on from the Access tab and returns its path.
func publicLink(t *testing.T, b *browser) string {
	t.Helper()
	b.get("/admin/products/thermostat?tab=access")
	rec := b.post("/admin/products/thermostat/install-page", url.Values{"action": {"on"}})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("switching on: %d %s", rec.Code, rec.Body)
	}
	m := installLink.FindStringSubmatch(b.get("/admin/products/thermostat?tab=access").Body.String())
	if m == nil {
		t.Fatal("the Access tab shows no link")
	}
	return m[0]
}

func TestThePublicInstallPage(t *testing.T) {
	f, b := newAdminFixture(t)
	app, factory := s3Factory(t)
	r := newRelease("1.0.0", string(app))
	f.expect(f.uploadSigned(r, r.signed(t, f.signer, "stable"), "stable", factory), http.StatusCreated, "")
	b.login()
	expectPage(t, b.get("/admin/products/thermostat?tab=access"), http.StatusOK, "Public install page", "Switch on",
		"the current release of stable, now 1.0.0")

	link := publicLink(t, b)
	anon := newBrowser(t, f.s)
	page := anon.get(link)
	expectPage(t, page, http.StatusOK, "Install thermostat on a device", `data-public="1"`,
		`data-factory-url="`+link+`/files/factory.bin"`, `data-report-url="`+link+`/installed"`, "1.0.0")
	body := page.Body.String()
	for _, admin := range []string{"/admin/", "Log out", "install-csrf", "Factory image"} {
		if strings.Contains(body, admin) {
			t.Errorf("the public page shows %q", admin)
		}
	}
	if csp := page.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") {
		t.Errorf("CSP %q", csp)
	}
	file := anon.get(link + "/files/factory.bin")
	if file.Code != http.StatusOK || !bytes.Equal(file.Body.Bytes(), factory) {
		t.Fatalf("factory image: %d, %d bytes", file.Code, file.Body.Len())
	}

	// Unknown and malformed links say nothing about any product.
	for _, path := range []string{"/install/" + strings.Repeat("0", 32), "/install/thermostat", "/install/x/files/factory.bin"} {
		rec := anon.get(path)
		if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "thermostat") {
			t.Errorf("%s: %d", path, rec.Code)
		}
	}

	// A new link kills the old one; switching off kills the new one.
	b.get("/admin/products/thermostat?tab=access")
	b.post("/admin/products/thermostat/install-page", url.Values{"action": {"new-link"}})
	newLink := installLink.FindStringSubmatch(b.get("/admin/products/thermostat?tab=access").Body.String())[0]
	if newLink == link || anon.get(link).Code != http.StatusNotFound || anon.get(newLink).Code != http.StatusOK {
		t.Error("the new link didn't replace the old one")
	}
	b.post("/admin/products/thermostat/install-page", url.Values{"action": {"off"}})
	if anon.get(newLink).Code != http.StatusNotFound || anon.get(newLink+"/files/factory.bin").Code != http.StatusNotFound {
		t.Error("the page still works when off")
	}
	for _, action := range []string{"public-install-on", "public-install-new-link", "public-install-off"} {
		if n := auditCount(t, f.s, action, localActor); n != 1 {
			t.Errorf("%d %s entries", n, action)
		}
	}
	// Off, there's no new link to make.
	b.get("/admin/products/thermostat?tab=access")
	if rec := b.post("/admin/products/thermostat/install-page", url.Values{"action": {"new-link"}}); rec.Code != http.StatusBadRequest {
		t.Errorf("a new link while off: %d", rec.Code)
	}
}

func TestThePublicPageOffersWhatTheAdminChose(t *testing.T) {
	f, b := newAdminFixture(t)
	app, factory := s3Factory(t)
	r1 := newRelease("1.0.0", string(app))
	f.expect(f.uploadSigned(r1, r1.signed(t, f.signer, "stable"), "stable", factory), http.StatusCreated, "")
	b.login()
	link := publicLink(t, b)
	anon := newBrowser(t, f.s)

	// stable moves on to a release without a factory image: the page can't install anything now.
	f.expect(f.upload(newRelease("1.1.0", "no factory image"), "stable"), http.StatusCreated, "")
	rec := anon.get(link)
	expectPage(t, rec, http.StatusServiceUnavailable, "Nothing can be installed from this page right now")
	if strings.Contains(rec.Body.String(), "1.1.0") || anon.get(link+"/files/factory.bin").Code != http.StatusServiceUnavailable {
		t.Error("the page gives details of what it can't install")
	}
	expectPage(t, b.get("/admin/products/thermostat?tab=access"), http.StatusOK, "1.1.0 has no factory image")

	// Pin 1.0.0: the page offers it again, and it can't be deleted while offered.
	old, err := store.ReleaseByID(context.Background(), f.s.db, f.product.ID, firstRelease(t, f))
	if err != nil {
		t.Fatal(err)
	}
	b.get("/admin/products/thermostat?tab=access")
	offer := "release:" + strconv.FormatInt(old.ID, 10)
	if rec := b.post("/admin/products/thermostat/install-page", url.Values{"action": {"offer"}, "offer": {offer}}); rec.Code != http.StatusSeeOther {
		t.Fatalf("pinning: %d %s", rec.Code, rec.Body)
	}
	expectPage(t, anon.get(link), http.StatusOK, "1.0.0")
	expectPage(t, b.get("/admin/products/thermostat?tab=access"), http.StatusOK, "1.0.0 from stable, pinned", `value="`+offer+`" selected`)
	b.get("/admin/products/thermostat")
	expectPage(t, b.post("/admin/products/thermostat/releases/"+strconv.FormatInt(old.ID, 10)+"/delete", url.Values{"confirm": {"1"}}),
		http.StatusConflict, "the public install page offers")

	// Bad offers are refused.
	b.get("/admin/products/thermostat?tab=access")
	for _, bad := range []string{"", "release:x", "release:999", "channel:no spaces", "nightly"} {
		if rec := b.post("/admin/products/thermostat/install-page", url.Values{"action": {"offer"}, "offer": {bad}}); rec.Code != http.StatusBadRequest {
			t.Errorf("offer %q: %d", bad, rec.Code)
		}
	}
}

// firstRelease returns the id of the product's first release.
func firstRelease(t *testing.T, f *uploadFixture) int64 {
	t.Helper()
	var id int64
	if err := f.s.db.QueryRow(`SELECT min(id) FROM releases WHERE product_id = ?`, f.product.ID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestThePublicPageCountsInstalls(t *testing.T) {
	f, b := newAdminFixture(t)
	app, factory := s3Factory(t)
	r := newRelease("1.0.0", string(app))
	f.expect(f.uploadSigned(r, r.signed(t, f.signer, "stable"), "stable", factory), http.StatusCreated, "")
	b.login()
	link := publicLink(t, b)

	anon := newBrowser(t, f.s)
	anon.get(link)
	anon.header.Set("Origin", f.s.cfg.PublicURL.String())
	if rec := anon.post(link+"/installed", nil); rec.Code != http.StatusNoContent {
		t.Fatalf("reporting: %d %s", rec.Code, rec.Body)
	}
	// Only from the page itself.
	elsewhere := newBrowser(t, f.s)
	elsewhere.header.Set("Origin", "https://elsewhere.example")
	if rec := elsewhere.post(link+"/installed", nil); rec.Code != http.StatusForbidden {
		t.Errorf("from another site: %d", rec.Code)
	}
	if rec := newBrowser(t, f.s).post(link+"/installed", nil); rec.Code != http.StatusForbidden {
		t.Errorf("without an Origin: %d", rec.Code)
	}
	if rec := anon.post("/install/"+strings.Repeat("0", 32)+"/installed", nil); rec.Code != http.StatusNotFound {
		t.Errorf("an unknown link: %d", rec.Code)
	}
	if err := f.s.counts.Flush(context.Background(), f.s.db); err != nil {
		t.Fatal(err)
	}
	counts, err := store.ProductCounts(context.Background(), f.s.db, f.product.ID, store.CountInstall, time.Now())
	if err != nil || len(counts) != 1 {
		t.Fatalf("%+v %v", counts, err)
	}
	expectPage(t, b.get("/admin/products/thermostat?tab=access"), http.StatusOK,
		"Installed from this page: 1 today and 1 in 30 days with the offered release")
	var audited int
	f.s.db.QueryRow(`SELECT count(*) FROM audit_log WHERE action = 'flash-device'`).Scan(&audited)
	if audited != 0 {
		t.Errorf("a public install was audited")
	}
}

func TestADeviceTokenWarnsOnThePublicPage(t *testing.T) {
	f, b := newAdminFixture(t)
	b.login()
	b.get("/admin/products/thermostat?tab=access")
	b.post("/admin/products/thermostat/token", url.Values{"token": {"a-long-device-token"}})
	expectPage(t, b.get("/admin/products/thermostat?tab=access"), http.StatusOK,
		"requires a device token, but the public install page lets anyone with its link download")
	if !f.product.Install.On() && f.product.Name != "thermostat" {
		t.Fatal("unexpected fixture")
	}
}

// A factory image damaged on disk is refused before it reaches the install page (#16).
func TestADamagedFactoryImageIsNotSent(t *testing.T) {
	f, b := newAdminFixture(t)
	app, factory := s3Factory(t)
	r := newRelease("1.0.0", string(app))
	f.expect(f.uploadSigned(r, r.signed(t, f.signer, "stable"), "stable", factory), http.StatusCreated, "")
	b.login()
	link := publicLink(t, b)
	if err := os.Truncate(f.s.imagePath("thermostat", shaHex(factory)), int64(len(factory)/2)); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/admin/products/thermostat/factory/" + shaHex(app) + ".bin", link + "/files/factory.bin"} {
		var rec *httptest.ResponseRecorder
		if strings.HasPrefix(path, "/admin/") {
			rec = b.get(path)
		} else {
			rec = newBrowser(t, f.s).get(path)
		}
		if rec.Code != http.StatusInternalServerError || rec.Body.Len() > 10000 && bytes.Contains(rec.Body.Bytes(), factory[:64]) {
			t.Errorf("%s: %d, %d bytes", path, rec.Code, rec.Body.Len())
		}
	}
}
