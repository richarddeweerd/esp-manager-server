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
	lamp, err := store.CreateProduct(ctx, f.s.db, "lamp-r1", "", 0, "test")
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
	if _, err := store.SetProductGroup(ctx, f.s.db, lamp, lamps.ID, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ChangeGroupKey(ctx, f.s.db, lamps.ID, publicPEM(t, groupSigner), true, "test"); err != nil {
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
	expectPage(t, b.get("/admin/products"), 200, "Set the group&#39;s Public Key.", fp, "Change the group's Public Key")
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

// Changing or removing a key in use asks first, naming the products it applies to.
func TestChangingAPublicKeyAsksFirst(t *testing.T) {
	f, b := newAdminFixture(t)
	b.login()
	ctx := context.Background()
	b.post("/admin/groups", url.Values{"name": {"Lamps"}})
	g, _ := store.GroupByName(ctx, f.s.db, "Lamps")
	gid := strconv.FormatInt(g.ID, 10)
	first, second := publicPEM(t, newKey(t)), publicPEM(t, newKey(t))
	expectRedirect(t, b.post("/admin/groups/"+gid+"/key", url.Values{"public_key": {first}}), "/admin/products")
	for _, name := range []string{"lamp-r1", "lamp-r2"} {
		expectRedirect(t, b.post("/admin/products", url.Values{"name": {name}, "group": {gid}}), "/admin/products/"+name+"?tab=upload")
	}

	// The group's key: a confirmation listing both products, then the change.
	expectPage(t, b.post("/admin/groups/"+gid+"/key", url.Values{"public_key": {"junk"}}), http.StatusBadRequest, "The Public Key")
	page := b.post("/admin/groups/"+gid+"/key", url.Values{"public_key": {second}})
	expectPage(t, page, 200, "Change the Public Key of the group Lamps", "lamp-r1", "lamp-r2",
		store.KeyFingerprint(first), store.KeyFingerprint(second), "Devices only accept releases", `name="confirm" value="1"`)
	if g, _ := store.GroupByID(ctx, f.s.db, g.ID); g.PublicKeyPEM != first {
		t.Fatal("changed before the confirmation")
	}
	expectRedirect(t, b.post("/admin/groups/"+gid+"/key", url.Values{"public_key": {second}, "confirm": {"1"}}), "/admin/products")
	if g, _ := store.GroupByID(ctx, f.s.db, g.ID); g.PublicKeyPEM != strings.TrimSpace(second)+"\n" {
		t.Fatal("not changed after the confirmation")
	}

	// A product's own key over the group's asks too; going back to the group's as well.
	b.get("/admin/products/lamp-r1?tab=settings")
	expectPage(t, b.post("/admin/products/lamp-r1/key", url.Values{"public_key": {first}}), 200,
		"Change the Public Key of lamp-r1", store.KeyFingerprint(second), store.KeyFingerprint(first))
	expectRedirect(t, b.post("/admin/products/lamp-r1/key", url.Values{"public_key": {first}, "confirm": {"1"}}),
		"/admin/products/lamp-r1?tab=settings")
	expectPage(t, b.get("/admin/products/lamp-r1?tab=settings"), 200, "Set lamp-r1&#39;s Public Key.", "lamp-r1's own Public Key",
		"Use the group's Public Key instead")
	expectPage(t, b.post("/admin/products/lamp-r1/key", url.Values{"clear": {"1"}}), 200, "Change the Public Key of lamp-r1", "Remove the key")
	expectRedirect(t, b.post("/admin/products/lamp-r1/key", url.Values{"clear": {"1"}, "confirm": {"1"}}),
		"/admin/products/lamp-r1?tab=settings")
	expectPage(t, b.get("/admin/products/lamp-r1?tab=settings"), 200, "uses the group&#39;s Public Key now", "the Public Key of the group Lamps")

	// Removing the group's key: both products are left without one.
	page = b.post("/admin/groups/"+gid+"/key", url.Values{"clear": {"1"}})
	expectPage(t, page, 200, "uploads to them are refused", "lamp-r1", "lamp-r2")
	expectRedirect(t, b.post("/admin/groups/"+gid+"/key", url.Values{"clear": {"1"}, "confirm": {"1"}}), "/admin/products")
	expectPage(t, b.get("/admin/products/lamp-r2?tab=settings"), 200, "No Public Key")
	// Setting a key where none is in effect needs no confirmation.
	expectRedirect(t, b.post("/admin/products/lamp-r2/key", url.Values{"public_key": {first}}), "/admin/products/lamp-r2?tab=settings")
	// Its group has no key to go back to, so the button removes the key.
	rec := b.get("/admin/products/lamp-r2?tab=settings")
	expectPage(t, rec, 200, "Remove the Public Key")
	if strings.Contains(rec.Body.String(), "Use the group's Public Key instead") {
		t.Error("offers the group's Public Key, which the group doesn't have")
	}
	if n := auditCount(t, f.s, "set-group-key", localActor); n != 3 {
		t.Errorf("%d set-group-key entries, want 3", n)
	}
	if n := auditCount(t, f.s, "set-public-key", localActor); n != 3 {
		t.Errorf("%d set-public-key entries, want 3", n)
	}
}

// A group key uploads to the products in its group at the time of the upload, on its channels.
func TestGroupAPIKeyUploads(t *testing.T) {
	f := newUploadFixture(t)
	ctx := context.Background()
	lamps, _ := store.CreateGroup(ctx, f.s.db, "Lamps", "", "test")
	store.ChangeGroupKey(ctx, f.s.db, lamps.ID, publicPEM(t, f.signer), true, "test")
	lamp, _ := store.CreateProduct(ctx, f.s.db, "lamp-r1", "", 0, "test")
	store.SetProductGroup(ctx, f.s.db, lamp, lamps.ID, "test")
	key, _, err := store.CreateAPIKey(ctx, f.s.db, store.GroupKeys(lamps), "ci", "beta", "test")
	if err != nil {
		t.Fatal(err)
	}
	r := newRelease("1.0.0", "lamp image")
	upload := func(product, channel string) *httptest.ResponseRecorder {
		return f.post(product, key, part{"channel", channel},
			part{"manifest", string(r.signed(t, f.signer, channel))}, part{"image", "lamp image"})
	}
	if rec := upload("lamp-r1", "beta"); rec.Code != http.StatusCreated {
		t.Fatalf("to a product in the group: %d %s", rec.Code, rec.Body)
	}
	f.expect(upload("lamp-r1", "stable"), http.StatusForbidden, "forbidden")
	for _, product := range []string{"thermostat", "nothing"} {
		body := f.expect(upload(product, "beta"), http.StatusForbidden, "forbidden")
		if msg, _ := body["message"].(string); !strings.Contains(msg, "group Lamps") {
			t.Errorf("%s: message %q", product, msg)
		}
	}
	// thermostat joins the group: the key covers it now.
	store.SetProductGroup(ctx, f.s.db, f.product, lamps.ID, "test")
	if rec := upload("thermostat", "beta"); rec.Code != http.StatusCreated {
		t.Fatalf("to a product added later: %d %s", rec.Code, rec.Body)
	}
	// lamp-r1 leaves: it isn't covered any more.
	store.SetProductGroup(ctx, f.s.db, lamp, 0, "test")
	f.expect(upload("lamp-r1", "beta"), http.StatusForbidden, "forbidden")
}

func TestGroupAPIKeyPages(t *testing.T) {
	f, b := newAdminFixture(t)
	b.login()
	ctx := context.Background()
	b.post("/admin/groups", url.Values{"name": {"Lamps"}})
	g, _ := store.GroupByName(ctx, f.s.db, "Lamps")
	gid := strconv.FormatInt(g.ID, 10)
	b.post("/admin/products", url.Values{"name": {"lamp-r1"}, "group": {gid}})

	expectPage(t, b.post("/admin/groups/"+gid+"/keys", url.Values{"name": {""}}), http.StatusBadRequest, "name must be")
	expectPage(t, b.post("/admin/groups/999/keys", url.Values{"name": {"ci"}}), http.StatusNotFound)
	page := b.post("/admin/groups/"+gid+"/keys", url.Values{"name": {"GitLab CI"}, "channels": {"beta, stable"}})
	expectPage(t, page, 200, "espms_", "the products in group Lamps", "beta, stable")
	keys, _ := store.ListAPIKeys(ctx, f.s.db, store.GroupKeys(g))
	if len(keys) != 1 {
		t.Fatalf("%d group keys", len(keys))
	}
	id := keys[0].ID
	expectPage(t, b.get("/admin/products"), 200, "GitLab CI", id, `/admin/groups/`+gid+`/keys/`+id+`/revoke`)
	expectPage(t, b.get("/admin/products/lamp-r1?tab=access"), 200, "Keys of the group Lamps upload to lamp-r1 too", id)
	if strings.Contains(b.get("/admin/products/thermostat?tab=access").Body.String(), id) {
		t.Error("a product outside the group lists the group's key")
	}

	// A product's key can't be revoked through a group, nor a group's key through another group.
	b.get("/admin/products/thermostat?tab=access")
	b.post("/admin/products/thermostat/keys", url.Values{"name": {"own"}})
	own, _ := store.ListAPIKeys(ctx, f.s.db, store.ProductKeys(f.product))
	expectPage(t, b.post("/admin/groups/"+gid+"/keys/"+own[0].ID+"/revoke", nil), http.StatusNotFound)
	b.post("/admin/groups", url.Values{"name": {"Heaters"}})
	h, _ := store.GroupByName(ctx, f.s.db, "Heaters")
	expectPage(t, b.post("/admin/groups/"+strconv.FormatInt(h.ID, 10)+"/keys/"+id+"/revoke", nil), http.StatusNotFound)

	expectRedirect(t, b.post("/admin/groups/"+gid+"/keys/"+id+"/revoke", nil), "/admin/products")
	expectPage(t, b.get("/admin/products"), 200, "Revoked the key "+id, "revoked")
	expectRedirect(t, b.post("/admin/groups/"+gid+"/keys/"+id+"/revoke", nil), "/admin/products")
	if strings.Contains(b.get("/admin/products/lamp-r1?tab=access").Body.String(), "Keys of the group") {
		t.Error("a revoked group key is still listed on the product")
	}
	if auditCount(t, f.s, "create-key", localActor) != 2 || auditCount(t, f.s, "revoke-key", localActor) != 1 {
		t.Error("audit entries")
	}
}
