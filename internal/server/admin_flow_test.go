package server

import (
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

var releaseLink = regexp.MustCompile(`href="/admin/products/thermostat/releases/(\d+)">([^<]+)</a>`)

// releaseIDs maps "<version>" to its release ID for each channel section of the product page,
// in page order: the first match per version is the first channel listed (beta before stable).
func releaseIDs(t *testing.T, b *browser) map[string][]string {
	t.Helper()
	page := b.get("/admin/products/thermostat").Body.String()
	out := map[string][]string{}
	for _, m := range releaseLink.FindAllStringSubmatch(page, -1) {
		// A channel's current release is linked from its header and its history.
		if ids := out[m[2]]; len(ids) > 0 && ids[len(ids)-1] == m[1] {
			continue
		}
		out[m[2]] = append(out[m[2]], m[1])
	}
	return out
}

func TestCreatingAProduct(t *testing.T) {
	f, b := newAdminFixture(t)
	b.login()
	key := publicPEM(t, newKey(t))
	expectPage(t, b.post("/admin/products", url.Values{"name": {"Heater"}, "public_key": {key}}),
		http.StatusBadRequest, "a–z")
	expectPage(t, b.post("/admin/products", url.Values{"name": {"admin"}, "public_key": {key}}),
		http.StatusBadRequest, "server&#39;s own paths")
	expectPage(t, b.post("/admin/products", url.Values{"name": {"heater"}, "public_key": {"not a key"}}),
		http.StatusBadRequest, "The Public Key", "value=\"heater\"")
	expectPage(t, b.post("/admin/products", url.Values{"name": {"thermostat"}, "public_key": {key}}),
		http.StatusConflict, "There&#39;s a product with that name already.")

	expectRedirect(t, b.post("/admin/products", url.Values{"name": {"heater"}, "public_key": {key}}), "/admin/products/heater?tab=upload")
	expectPage(t, b.get("/admin/products/heater?tab=upload"), 200, "Created heater.", "Upload a release")
	expectPage(t, b.get("/admin/products/heater?tab=access"), 200, `setServer("https://updates.example.com/heater/")`)
	expectPage(t, b.get("/admin/products"), 200, `href="/admin/products/heater"`, `href="/admin/products/thermostat"`)
	if auditCount(t, f.s, "create-product", localActor) != 1 {
		t.Error("creating the product isn't in the audit log")
	}
	expectPage(t, b.get("/admin/products/nothing"), http.StatusNotFound, "no product called nothing")
}

func TestProductGroups(t *testing.T) {
	f, b := newAdminFixture(t)
	b.login()
	// Without groups, the list has a single section and the product page points to it.
	expectPage(t, b.get("/admin/products"), 200, "<h2>No group</h2>", "1 product ·")
	expectPage(t, b.get("/admin/products/thermostat?tab=settings"), 200, "No groups yet")

	expectPage(t, b.post("/admin/groups", url.Values{"name": {"  "}}), http.StatusBadRequest, "A group needs a name.")
	expectRedirect(t, b.post("/admin/groups", url.Values{"name": {"Thermostats"}, "description": {"Every revision"}}),
		"/admin/products")
	expectPage(t, b.get("/admin/products"), 200, "Created the group Thermostats.", "<h2>Thermostats</h2>",
		"Every revision", "No products in this group yet.")
	expectPage(t, b.post("/admin/groups", url.Values{"name": {"thermostats"}}), http.StatusConflict, "a group with that name already")
	g, err := store.GroupByName(context.Background(), f.s.db, "Thermostats")
	if err != nil {
		t.Fatal(err)
	}
	gid := strconv.FormatInt(g.ID, 10)

	// A new product can start in the group; an existing one moves on its page.
	key := publicPEM(t, newKey(t))
	expectRedirect(t, b.post("/admin/products", url.Values{"name": {"thermostat-r2"}, "public_key": {key}, "group": {gid}}),
		"/admin/products/thermostat-r2?tab=upload")
	b.get("/admin/products/thermostat")
	expectPage(t, b.post("/admin/products/thermostat/group", url.Values{"group": {"x"}}), http.StatusBadRequest, "Pick a group")
	expectPage(t, b.post("/admin/products/thermostat/group", url.Values{"group": {"999"}}), http.StatusBadRequest, "no longer exists")
	expectRedirect(t, b.post("/admin/products/thermostat/group", url.Values{"group": {gid}}), "/admin/products/thermostat?tab=settings")
	expectPage(t, b.get("/admin/products/thermostat?tab=settings"), 200, `value="`+gid+`" selected`)
	page := b.get("/admin/products")
	expectPage(t, page, 200, "2 products ·")
	if strings.Contains(page.Body.String(), "<h2>No group</h2>") {
		t.Error("an empty No group section is shown")
	}

	// Rename; deleting needs an empty group.
	expectRedirect(t, b.post("/admin/groups/"+gid, url.Values{"name": {"Thermostat family"}}), "/admin/products")
	expectPage(t, b.get("/admin/products"), 200, "<h2>Thermostat family</h2>")
	expectPage(t, b.post("/admin/groups/"+gid+"/delete", nil), http.StatusConflict, "Only an empty group can be deleted")
	expectPage(t, b.post("/admin/groups/999/delete", nil), http.StatusNotFound)
	for _, p := range []string{"thermostat", "thermostat-r2"} {
		b.get("/admin/products/" + p)
		expectRedirect(t, b.post("/admin/products/"+p+"/group", url.Values{"group": {""}}), "/admin/products/"+p+"?tab=settings")
	}
	expectRedirect(t, b.post("/admin/groups/"+gid+"/delete", nil), "/admin/products")
	if groups, _ := store.Groups(context.Background(), f.s.db); len(groups) != 0 {
		t.Errorf("groups left: %+v", groups)
	}
	// Creating a product in a group is one create-product entry naming the group.
	if n := auditCount(t, f.s, "set-group", localActor); n != 3 {
		t.Errorf("%d set-group entries in the audit log, want 3", n)
	}

	// Group forms need the CSRF token like every other form.
	b.csrf = "wrong"
	expectPage(t, b.post("/admin/groups", url.Values{"name": {"Heaters"}}), http.StatusForbidden)
}

func TestUploadPromoteMakeCurrentAndDelete(t *testing.T) {
	f, b := newAdminFixture(t)
	b.login()
	one, two := newRelease("1.0.0", "image one"), newRelease("1.1.0", "image two")

	// Upload 1.0.0 and 1.1.0 to stable through the form.
	expectRedirect(t, b.upload("thermostat", "stable", one.signed(t, f.signer, "stable"), one.image, b.csrf), "/admin/products/thermostat")
	expectPage(t, b.get("/admin/products/thermostat"), 200, "stable serves 1.0.0 now.")
	expectRedirect(t, b.upload("thermostat", "stable", two.signed(t, f.signer, "stable"), two.image, b.csrf), "/admin/products/thermostat")
	if f.current("stable") != "1.1.0" {
		t.Fatalf("stable serves %q", f.current("stable"))
	}
	var by string
	f.s.db.QueryRow(`SELECT uploaded_by FROM releases WHERE version = '1.1.0'`).Scan(&by)
	if by != localActor {
		t.Errorf("uploaded by %q", by)
	}

	// The API's checks, shown on the page with their code; nothing changes.
	b.get("/admin/products/thermostat")
	rec := b.upload("thermostat", "beta", two.signed(t, f.signer, "stable"), two.image, b.csrf)
	expectPage(t, rec, http.StatusBadRequest, "signature-invalid", "for channel beta", `value="beta"`)
	if f.current("beta") != "" {
		t.Fatal("a refused upload was published")
	}
	b.get("/admin/products/thermostat")
	expectPage(t, b.upload("thermostat", "stable", one.signed(t, f.signer, "stable"), one.image, b.csrf),
		http.StatusConflict, "older-than-current")
	f.noIncomingFiles()

	// Promotion: 1.1.0 to beta without the image, the browser's file field left empty.
	b.get("/admin/products/thermostat")
	expectRedirect(t, b.upload("thermostat", "beta", two.signed(t, f.signer, "beta"), nil, b.csrf), "/admin/products/thermostat")
	if f.current("beta") != "1.1.0" {
		t.Fatalf("beta serves %q", f.current("beta"))
	}

	ids := releaseIDs(t, b)
	if len(ids["1.1.0"]) != 2 || len(ids["1.0.0"]) != 1 {
		t.Fatalf("release links %v", ids)
	}
	betaTwo, stableTwo, stableOne := ids["1.1.0"][0], ids["1.1.0"][1], ids["1.0.0"][0]

	// The release page explains what going back does.
	rec = b.get("/admin/products/thermostat/releases/" + stableOne)
	expectPage(t, rec, 200, "stable serves 1.1.0 now", "keep it: they ignore an older Manifest",
		"--downgrade-from 1.1.0", "Make 1.0.0 current on stable")
	expectPage(t, b.get("/admin/products/thermostat/releases/"+stableTwo), 200, "can't be deleted")
	expectPage(t, b.get("/admin/products/thermostat/releases/999"), http.StatusNotFound)
	expectPage(t, b.get("/admin/products/thermostat/releases/x"), http.StatusNotFound)

	// Make current: stable serves 1.0.0 again.
	b.get("/admin/products/thermostat/releases/" + stableOne)
	expectRedirect(t, b.post("/admin/products/thermostat/releases/"+stableOne+"/current", nil), "/admin/products/thermostat")
	if f.current("stable") != "1.0.0" {
		t.Fatalf("stable serves %q after Make current", f.current("stable"))
	}
	expectPage(t, b.get("/admin/products/thermostat"), 200, "stable serves 1.0.0 again, instead of 1.1.0.")
	if auditCount(t, f.s, "make-current", localActor) != 1 {
		t.Error("Make current isn't in the audit log")
	}

	// Delete: never the current release, only with the box ticked; the image stays while beta
	// still uses it.
	expectPage(t, b.post("/admin/products/thermostat/releases/"+stableOne+"/delete", url.Values{"confirm": {"1"}}),
		http.StatusConflict, "Make another release current first")
	expectPage(t, b.post("/admin/products/thermostat/releases/"+stableTwo+"/delete", nil), http.StatusBadRequest, "Tick the box")
	expectRedirect(t, b.post("/admin/products/thermostat/releases/"+stableTwo+"/delete", url.Values{"confirm": {"1"}}),
		"/admin/products/thermostat")
	twoSHA := two.fields["sha256"].(string)
	imageFile := f.s.imagePath("thermostat", twoSHA)
	if _, err := os.Stat(imageFile); err != nil {
		t.Fatal("the image beta serves was removed")
	}
	rec = httptest.NewRecorder()
	f.s.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/thermostat/images/"+twoSHA+".bin", nil))
	if rec.Code != 200 {
		t.Fatalf("beta's image: %d", rec.Code)
	}

	// Move beta back to 1.0.0's image and delete 1.1.0 from beta: its image goes.
	b.get("/admin/products/thermostat")
	expectRedirect(t, b.upload("thermostat", "beta", newRelease("1.2.0", "image three").signed(t, f.signer, "beta"),
		[]byte("image three"), b.csrf), "/admin/products/thermostat")
	b.get("/admin/products/thermostat/releases/" + betaTwo)
	expectRedirect(t, b.post("/admin/products/thermostat/releases/"+betaTwo+"/delete", url.Values{"confirm": {"1"}}),
		"/admin/products/thermostat")
	if _, err := os.Stat(imageFile); !os.IsNotExist(err) {
		t.Errorf("an unused image is still on disk: %v", err)
	}
	if auditCount(t, f.s, "delete-release", localActor) != 2 {
		t.Error("deleting isn't in the audit log")
	}
	// Another product's release can't be reached through this product.
	store.CreateProduct(context.Background(), f.s.db, "heater", publicPEM(t, newKey(t)), 0, "test")
	expectPage(t, b.get("/admin/products/heater/releases/"+stableOne), http.StatusNotFound)
	expectPage(t, b.post("/admin/products/heater/releases/"+stableOne+"/current", nil), http.StatusNotFound)
	if f.current("stable") != "1.0.0" {
		t.Error("another product's page changed thermostat")
	}
}

// An upload of an image while a release that used it is being deleted must not lose it: the
// upload waits until the delete has removed the file, then puts it back.
func TestAnUploadDuringADeleteKeepsItsImage(t *testing.T) {
	f, b := newAdminFixture(t)
	b.login()
	one, two := newRelease("1.0.0", "image one"), newRelease("1.1.0", "image two")
	f.expect(f.upload(one, "stable"), http.StatusCreated, "")
	f.expect(f.upload(two, "stable"), http.StatusCreated, "")
	var stableOne string
	f.s.db.QueryRow(`SELECT id FROM releases WHERE version = '1.0.0'`).Scan(&stableOne)

	// Deleting 1.0.0 from stable removes image one; meanwhile 1.0.0 goes to beta with that image.
	done := make(chan *httptest.ResponseRecorder, 1)
	f.s.beforeImageRemoval = func() {
		go func() { done <- f.upload(one, "beta") }()
		time.Sleep(200 * time.Millisecond)
	}
	b.get("/admin/products/thermostat/releases/" + stableOne)
	expectRedirect(t, b.post("/admin/products/thermostat/releases/"+stableOne+"/delete", url.Values{"confirm": {"1"}}),
		"/admin/products/thermostat")
	f.expect(<-done, http.StatusCreated, "")

	sha := one.fields["sha256"].(string)
	rec := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/thermostat/images/"+sha+".bin", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("beta serves 1.0.0, but its image answers %d", rec.Code)
	}
}

func TestDeviceTokenForm(t *testing.T) {
	f, b := newAdminFixture(t)
	b.login()
	expectRedirect(t, b.upload("thermostat", "stable", newRelease("1.0.0", "image").signed(t, f.signer, "stable"),
		[]byte("image"), b.csrf), "/admin/products/thermostat")
	device := func(token string) int {
		r := httptest.NewRequest("GET", "/thermostat/stable.json", nil)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		f.s.Handler().ServeHTTP(rec, r)
		return rec.Code
	}

	b.get("/admin/products/thermostat")
	expectPage(t, b.post("/admin/products/thermostat/token", url.Values{"token": {"short"}}), http.StatusBadRequest, "16 to 256")
	// The same rule as the CLI's: devices send the token in a header, so no spaces (#15).
	expectPage(t, b.post("/admin/products/thermostat/token", url.Values{"token": {"a long device token"}}), http.StatusBadRequest, "no spaces")
	expectPage(t, b.post("/admin/products/thermostat/token", url.Values{"token": {""}}), http.StatusBadRequest, "Type the device token")
	expectRedirect(t, b.post("/admin/products/thermostat/token", url.Values{"token": {"a-long-device-token"}}), "/admin/products/thermostat?tab=access")
	if device("") != 401 || device("a-long-device-token") != 200 {
		t.Errorf("with a token: %d, %d", device(""), device("a-long-device-token"))
	}
	expectPage(t, b.get("/admin/products/thermostat?tab=access"), 200, "Devices must send the new token", "Stop requiring a token")
	if strings.Contains(b.get("/admin/products/thermostat").Body.String(), "a-long-device-token") {
		t.Error("the page shows the token")
	}
	expectPage(t, b.post("/admin/products/thermostat/token", url.Values{"clear": {"1"}}), http.StatusBadRequest, "Tick the box")
	expectRedirect(t, b.post("/admin/products/thermostat/token", url.Values{"clear": {"1"}, "confirm": {"1"}}), "/admin/products/thermostat?tab=access")
	if device("") != 200 {
		t.Errorf("without a token after clearing: %d", device(""))
	}
	if auditCount(t, f.s, "set-device-token", localActor) != 2 {
		t.Error("token changes aren't in the audit log")
	}
}

func TestAPIKeyForm(t *testing.T) {
	f, b := newAdminFixture(t)
	b.login()
	b.get("/admin/products/thermostat")
	expectPage(t, b.post("/admin/products/thermostat/keys", url.Values{"name": {""}}), http.StatusBadRequest, "1–64")
	expectPage(t, b.post("/admin/products/thermostat/keys", url.Values{"name": {"ci"}, "channels": {"beta, no good"}}),
		http.StatusBadRequest, "no good")

	rec := b.post("/admin/products/thermostat/keys", url.Values{"name": {"GitLab CI"}, "channels": {"beta, stable"}})
	expectPage(t, rec, 200, "can't be shown again", "on beta, stable")
	key := regexp.MustCompile(`espms_[0-9a-f]{12}_[0-9a-f]{64}`).FindString(rec.Body.String())
	if key == "" {
		t.Fatal("the page doesn't show the key")
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Error("the key's page may be cached")
	}

	// The key works with the API, for its channels only.
	r := newRelease("1.0.0", "image")
	f.expect(f.post("thermostat", key, part{"channel", "stable"}, part{"manifest", string(r.signed(t, f.signer, "stable"))},
		part{"image", string(r.image)}), http.StatusCreated, "")
	f.expect(f.post("thermostat", key, part{"channel", "nightly"}, part{"manifest", string(r.signed(t, f.signer, "nightly"))},
		part{"image", string(r.image)}), http.StatusForbidden, "forbidden")

	page := b.get("/admin/products/thermostat").Body.String()
	if strings.Contains(page, key) || !strings.Contains(page, "GitLab CI") {
		t.Fatal("the product page shows the key, or not its name")
	}
	id := key[6:18]
	// Revoking through another product's page doesn't work.
	store.CreateProduct(context.Background(), f.s.db, "heater", publicPEM(t, newKey(t)), 0, "test")
	expectPage(t, b.post("/admin/products/heater/keys/"+id+"/revoke", nil), http.StatusNotFound)
	expectRedirect(t, b.post("/admin/products/thermostat/keys/"+id+"/revoke", nil), "/admin/products/thermostat?tab=access")
	f.expect(f.post("thermostat", key, part{"channel", "stable"}), http.StatusUnauthorized, "unauthorized")
	expectPage(t, b.get("/admin/products/thermostat?tab=access"), 200, "Revoked the key "+id, "revoked")
	if auditCount(t, f.s, "create-key", localActor) != 1 || auditCount(t, f.s, "revoke-key", localActor) != 1 {
		t.Error("key changes aren't in the audit log")
	}
}

func TestAdminSecretsStayOutOfTheLog(t *testing.T) {
	f, b := newAdminFixture(t)
	b.login()
	b.get("/admin/products/thermostat")
	rec := b.post("/admin/products/thermostat/keys", url.Values{"name": {"ci"}})
	key := regexp.MustCompile(`espms_[0-9a-f]{12}_[0-9a-f]{64}`).FindString(rec.Body.String())
	b.post("/admin/products/thermostat/token", url.Values{"token": {"a-secret-device-token"}})
	out := f.logs.String()
	for _, secret := range []string{key, key[19:], "a-secret-device-token", adminPassword, b.cookies[sessionCookie], b.csrf} {
		if strings.Contains(out, secret) {
			t.Errorf("the log holds a secret: %.20s…", secret)
		}
	}
}

func TestProductPageTabs(t *testing.T) {
	_, b := newAdminFixture(t)
	b.login()
	for tab, want := range map[string]string{"": "Nothing uploaded yet", "nonsense": "Nothing uploaded yet",
		"upload": "Upload a release", "access": "<h2>API keys</h2>", "settings": "<h2>Audit log</h2>"} {
		page := b.get("/admin/products/thermostat?tab=" + tab)
		expectPage(t, page, 200, want, `class="active" aria-current="page"`)
	}
	// One tab at a time: the channels tab doesn't show the other tabs' forms.
	if page := b.get("/admin/products/thermostat").Body.String(); strings.Contains(page, `name="manifest"`) ||
		strings.Contains(page, `name="token"`) {
		t.Error("the channels tab shows another tab's forms")
	}
}
