package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/richarddeweerd/esp-manager-server/internal/store"
)

// A product without a Public Key of its own uses its group's; with neither, uploads are refused.
func TestUploadsUseTheGroupsPublicKey(t *testing.T) {
	f := newUploadFixture(t)
	ctx := context.Background()
	lamp, err := store.CreateProduct(ctx, f.s.db, "lamp-r1", "")
	if err != nil {
		t.Fatal(err)
	}
	f.product = lamp
	key := f.newAPIKey("ci", nil)
	groupSigner := newKey(t)
	r := newRelease("1.0.0", "lamp image")
	upload := func(signedWith string) *httptest.ResponseRecorder {
		k := f.signer
		if signedWith == "group" {
			k = groupSigner
		}
		return f.post("lamp-r1", key, part{"channel", "stable"},
			part{"manifest", string(r.signed(t, k, "stable"))}, part{"image", "lamp image"})
	}

	body := f.expect(upload("group"), http.StatusConflict, "no-public-key")
	if msg, _ := body["message"].(string); !strings.Contains(msg, "lamp-r1") {
		t.Errorf("message %q", msg)
	}

	lamps, err := store.CreateGroup(ctx, f.s.db, "Lamps", "", "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetProductGroup(ctx, f.s.db, lamp, lamps.ID, "test"); err != nil {
		t.Fatal(err)
	}
	if err := store.SetGroupKey(ctx, f.s.db, lamps.ID, publicPEM(t, groupSigner), "test"); err != nil {
		t.Fatal(err)
	}
	// Signed with another key: the message says it's the group's key that didn't verify.
	body = f.expect(upload("other"), http.StatusBadRequest, "signature-invalid")
	if msg, _ := body["message"].(string); !strings.Contains(msg, "of group Lamps") {
		t.Errorf("message %q", msg)
	}
	if rec := upload("group"); rec.Code != http.StatusCreated {
		t.Fatalf("signed with the group's key: %d %s", rec.Code, rec.Body)
	}
	rec := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/lamp-r1/stable.json", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"1.0.0"`) {
		t.Errorf("served: %d %s", rec.Code, rec.Body)
	}
}

// The admin pages: a product created without a key, a group's key, the key in effect, and a
// product keeping its group's key when it leaves.
func TestGroupPublicKeyPages(t *testing.T) {
	f, b := newAdminFixture(t)
	b.login()
	ctx := context.Background()
	expectRedirect(t, b.post("/admin/groups", url.Values{"name": {"Lamps"}}), "/admin/products")
	g, err := store.GroupByName(ctx, f.s.db, "Lamps")
	if err != nil {
		t.Fatal(err)
	}
	gid := strconv.FormatInt(g.ID, 10)

	expectRedirect(t, b.post("/admin/products", url.Values{"name": {"lamp-r1"}, "public_key": {""}, "group": {gid}}),
		"/admin/products/lamp-r1?tab=upload")
	expectPage(t, b.get("/admin/products/lamp-r1?tab=settings"), 200, "No Public Key", "uploads are refused")

	expectPage(t, b.post("/admin/groups/"+gid+"/key", url.Values{"public_key": {"nonsense"}}), http.StatusBadRequest, "The Public Key")
	expectPage(t, b.post("/admin/groups/999/key", url.Values{"public_key": {publicPEM(t, newKey(t))}}), http.StatusNotFound)
	groupKey := publicPEM(t, newKey(t))
	expectRedirect(t, b.post("/admin/groups/"+gid+"/key", url.Values{"public_key": {groupKey}}), "/admin/products")
	fp := store.KeyFingerprint(groupKey)
	expectPage(t, b.get("/admin/products"), 200, "Set the group&#39;s Public Key.", fp)
	if strings.Contains(b.get("/admin/products").Body.String(), `action="/admin/groups/`+gid+`/key"`) {
		t.Error("the form to set a key is still shown")
	}
	expectPage(t, b.post("/admin/groups/"+gid+"/key", url.Values{"public_key": {publicPEM(t, newKey(t))}}),
		http.StatusConflict, "has a Public Key already")
	page := b.get("/admin/products/lamp-r1?tab=settings")
	expectPage(t, page, 200, fp, "the Public Key of the group Lamps")
	if strings.Contains(page.Body.String(), "No Public Key") {
		t.Error("still says there's no key")
	}
	if auditCount(t, f.s, "set-group-key", localActor) != 1 {
		t.Error("setting the group's key isn't in the audit log")
	}

	expectRedirect(t, b.post("/admin/products/lamp-r1/group", url.Values{"group": {""}}), "/admin/products/lamp-r1?tab=settings")
	expectPage(t, b.get("/admin/products/lamp-r1?tab=settings"), 200, "keeps its old group&#39;s Public Key", fp, "lamp-r1's own Public Key")
}
