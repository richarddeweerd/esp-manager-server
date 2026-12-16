package store

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"strings"
	"testing"
)

// newPublicKey returns a fresh ECDSA P-256 Public Key as PEM.
func newPublicKey(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func TestGroupPublicKeys(t *testing.T) {
	db := testDB(t)
	own := testProduct(t, db, "lamp-own")
	bare, err := CreateProduct(ctx, db, "lamp-r1", "  ", 0, "test")
	if err != nil || bare.PublicKeyPEM != "" {
		t.Fatalf("a product without a key: %+v %v", bare, err)
	}
	var bad *BadInput
	if _, err := CreateProduct(ctx, db, "lamp-bad", "not a key", 0, "test"); !errors.As(err, &bad) || !strings.Contains(err.Error(), "Public Key") {
		t.Errorf("a broken key: %v", err)
	}
	effect := func(p *Product) KeyInEffect {
		t.Helper()
		fresh, err := ProductByName(ctx, db, p.Name)
		if err != nil {
			t.Fatal(err)
		}
		k, err := fresh.KeyInEffect(ctx, db)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	if k := effect(bare); k.PEM != "" || k.Group != "" {
		t.Errorf("no key anywhere: %+v", k)
	}

	lamps, _ := CreateGroup(ctx, db, "Lamps", "", "Ann")
	heaters, _ := CreateGroup(ctx, db, "Heaters", "", "Ann")
	if _, err := SetProductGroup(ctx, db, bare, lamps.ID, "Ann"); err != nil || bare.PublicKeyPEM != "" {
		t.Fatalf("into a group without a key: %v", err)
	}
	if k := effect(bare); k.PEM != "" {
		t.Errorf("a group without a key gives none: %+v", k)
	}

	groupKey := newPublicKey(t)
	if _, err := ChangeGroupKey(ctx, db, lamps.ID, "nonsense", true, "Ann"); !errors.As(err, &bad) {
		t.Errorf("a broken group key: %v", err)
	}
	if _, err := ChangeGroupKey(ctx, db, 999, groupKey, true, "Ann"); !errors.Is(err, ErrNotFound) {
		t.Errorf("an unknown group: %v", err)
	}
	if _, err := ChangeGroupKey(ctx, db, lamps.ID, groupKey, true, "Ann"); err != nil {
		t.Fatal(err)
	}
	if g, _ := GroupByName(ctx, db, "lamps"); g.PublicKeyPEM != strings.TrimSpace(groupKey)+"\n" {
		t.Errorf("stored group key %q", g.PublicKeyPEM)
	}
	if k := effect(bare); k.PEM == "" || k.Group != "Lamps" {
		t.Errorf("the group's key: %+v", k)
	}
	// A product's own key wins.
	if _, err := SetProductGroup(ctx, db, own, lamps.ID, "Ann"); err != nil {
		t.Fatal(err)
	}
	if k := effect(own); k.Group != "" || k.PEM != own.PublicKeyPEM {
		t.Errorf("own key: %+v", k)
	}

	// Leaving the group keeps the group's key as the product's own, so its devices still accept
	// its releases; a product with its own key is unchanged.
	if _, err := SetProductGroup(ctx, db, bare, heaters.ID, "Ann"); err != nil {
		t.Fatal(err)
	}
	if k := effect(bare); k.Group != "" || k.PEM != strings.TrimSpace(groupKey)+"\n" {
		t.Errorf("after moving: %+v", k)
	}
	ownBefore := own.PublicKeyPEM
	if _, err := SetProductGroup(ctx, db, own, 0, "Ann"); err != nil || own.PublicKeyPEM != ownBefore {
		t.Errorf("own key after leaving: %v", err)
	}
	entries, _, err := AuditLog(ctx, db, "lamp-r1", 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range entries {
		found = found || (e.Action == "set-group" && strings.Contains(strings.Join(e.Detail, " "), "keptKey"))
	}
	if !found {
		t.Errorf("the audit doesn't record the kept key: %+v", entries)
	}

	if KeyFingerprint("") != "" || len(KeyFingerprint(groupKey)) != 19 {
		t.Errorf("fingerprint %q", KeyFingerprint(groupKey))
	}
	if KeyFingerprint(groupKey) != KeyFingerprint(strings.TrimSpace(groupKey)+"\n") {
		t.Error("the fingerprint depends on whitespace")
	}
}

func TestChangingPublicKeys(t *testing.T) {
	db := testDB(t)
	lamps, _ := CreateGroup(ctx, db, "Lamps", "", "Ann")
	first, second := newPublicKey(t), newPublicKey(t)
	if _, err := ChangeGroupKey(ctx, db, lamps.ID, first, true, "Ann"); err != nil {
		t.Fatal(err)
	}
	r1, _ := CreateProduct(ctx, db, "lamp-r1", "", 0, "test")
	r2, _ := CreateProduct(ctx, db, "lamp-r2", "", 0, "test")
	own := testProduct(t, db, "lamp-own")
	for _, p := range []*Product{r1, r2, own} {
		if _, err := SetProductGroup(ctx, db, p, lamps.ID, "Ann"); err != nil {
			t.Fatal(err)
		}
	}
	// Unconfirmed, a change of a key in use only says what it would do.
	c, err := ChangeGroupKey(ctx, db, lamps.ID, second, false, "Ann")
	if err != nil || c.Applied || !c.NeedsConfirmation() || strings.Join(c.Products, ",") != "lamp-r1,lamp-r2" ||
		c.Old.PEM != first || c.New.PEM != second || c.New.Group != "Lamps" {
		t.Errorf("unconfirmed group key change: %+v %v", c, err)
	}
	if g, _ := GroupByID(ctx, db, lamps.ID); g.PublicKeyPEM != first {
		t.Error("an unconfirmed change was applied")
	}
	if c, err := ChangeGroupKey(ctx, db, lamps.ID, first, false, "Ann"); err != nil || c.Applied || !c.Unchanged() || c.NeedsConfirmation() {
		t.Errorf("the same key again: %+v %v", c, err)
	}
	if c, err := ChangeProductKey(ctx, db, r1, second, false, "Ann"); err != nil || c.Applied || !c.NeedsConfirmation() ||
		strings.Join(c.Products, ",") != "lamp-r1" || c.Old.Group != "Lamps" || c.New.Group != "" {
		t.Errorf("unconfirmed product key change: %+v %v", c, err)
	}
	// Giving a product the key it already uses from its group changes nothing for it.
	if c, err := ChangeProductKey(ctx, db, r1, first, false, "Ann"); err != nil || !c.Applied || c.NeedsConfirmation() || len(c.Products) != 0 {
		t.Errorf("own key equal to the group's: %+v %v", c, err)
	}
	ChangeProductKey(ctx, db, r1, "", true, "Ann")
	// A group without a key: setting one needs no confirmation.
	heaters, _ := CreateGroup(ctx, db, "Heaters", "", "Ann")
	h1, _ := CreateProduct(ctx, db, "heater-r1", "", 0, "test")
	SetProductGroup(ctx, db, h1, heaters.ID, "Ann")
	if c, err := ChangeGroupKey(ctx, db, heaters.ID, first, false, "Ann"); err != nil || !c.Applied || c.NeedsConfirmation() ||
		strings.Join(c.Products, ",") != "heater-r1" {
		t.Errorf("a first group key: %+v %v", c, err)
	}
	effect := func(p *Product) string {
		t.Helper()
		k, err := p.KeyInEffect(ctx, db)
		if err != nil {
			t.Fatal(err)
		}
		return k.PEM
	}

	// The group's key changes for the products without their own, and can be removed.
	if _, err := ChangeGroupKey(ctx, db, lamps.ID, second, true, "Ann"); err != nil {
		t.Fatal(err)
	}
	if effect(r1) != second || effect(own) != own.PublicKeyPEM {
		t.Error("after changing the group's key")
	}
	if _, err := ChangeGroupKey(ctx, db, lamps.ID, "", true, "Ann"); err != nil || effect(r1) != "" {
		t.Errorf("removing the group's key: %v", err)
	}

	// A product's own key: set, changed, cleared back to the group's.
	ChangeGroupKey(ctx, db, lamps.ID, first, true, "Ann")
	if _, err := ChangeProductKey(ctx, db, r2, "junk", true, "Ann"); err == nil {
		t.Error("a broken key was stored")
	}
	if _, err := ChangeProductKey(ctx, db, r2, second, true, "Ann"); err != nil || effect(r2) != second {
		t.Errorf("own key: %v", err)
	}
	if p, _ := ProductByName(ctx, db, "lamp-r2"); p.PublicKeyPEM != second {
		t.Error("own key not stored")
	}
	if _, err := ChangeProductKey(ctx, db, r2, "", true, "Ann"); err != nil || effect(r2) != first {
		t.Errorf("back to the group's key: %v", err)
	}
	entries, _, err := AuditLog(ctx, db, "lamp-r2", 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	var changes int
	for _, e := range entries {
		if e.Action == "set-public-key" {
			changes++
		}
	}
	if changes != 2 {
		t.Errorf("%d set-public-key entries, want 2", changes)
	}
	all, _, _ := AuditLog(ctx, db, "", 0, 100)
	var groupChanges int
	for _, e := range all {
		if e.Action == "set-group-key" {
			groupChanges++
		}
	}
	if groupChanges != 5 { // unconfirmed and unchanged ones leave none
		t.Errorf("%d set-group-key entries, want 5", groupChanges)
	}
}

func TestGroupAPIKeys(t *testing.T) {
	db := testDB(t)
	lamps, _ := CreateGroup(ctx, db, "Lamps", "", "Ann")
	in := testProduct(t, db, "lamp-r1")
	out := testProduct(t, db, "heater")
	if _, err := SetProductGroup(ctx, db, in, lamps.ID, "Ann"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := CreateAPIKey(ctx, db, GroupKeys(lamps), "ci", "no spaces", "Ann"); err == nil {
		t.Error("a bad channel was accepted")
	}
	token, info, err := CreateAPIKey(ctx, db, GroupKeys(lamps), "ci", "beta", "Ann")
	if err != nil {
		t.Fatal(err)
	}
	id := info.ID
	k, err := AuthenticateAPIKey(ctx, db, token)
	if err != nil {
		t.Fatal(err)
	}
	if k.GroupID != lamps.ID || k.Group != "Lamps" || k.ProductID != 0 || k.Product != "" || !k.Allows("beta") || k.Allows("stable") {
		t.Errorf("key %+v", k)
	}
	if !k.Covers(in) || k.Covers(out) {
		t.Error("Covers")
	}
	// Membership counts at the time of the upload.
	SetProductGroup(ctx, db, out, lamps.ID, "Ann")
	if !k.Covers(out) {
		t.Error("a product added later isn't covered")
	}
	productToken, productInfo, _ := CreateAPIKey(ctx, db, ProductKeys(in), "own", "", "Ann")
	productKey := productInfo.ID
	if pk, _ := AuthenticateAPIKey(ctx, db, productToken); pk.Covers(out) || !pk.Covers(in) {
		t.Error("a product key covers another product")
	}

	if err := RevokeAPIKey(ctx, db, ptr(GroupKeys(lamps)), productKey, "Ann"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a product key revoked as the group's: %v", err)
	}
	if keys, err := ListAPIKeys(ctx, db, GroupKeys(lamps)); err != nil || len(keys) != 1 || keys[0].ID != id {
		t.Errorf("the group's keys: %+v %v", keys, err)
	}
	if keys, _ := ListAPIKeys(ctx, db, ProductKeys(in)); len(keys) != 1 || keys[0].ID != productKey {
		t.Errorf("the product's own keys: %+v", keys)
	}
	if err := RevokeAPIKey(ctx, db, ptr(GroupKeys(lamps)), token, "Ann"); err != nil {
		t.Fatal(err)
	}
	if _, err := AuthenticateAPIKey(ctx, db, token); !errors.Is(err, ErrBadKey) {
		t.Errorf("a revoked group key: %v", err)
	}
	all, _, _ := AuditLog(ctx, db, "", 0, 100)
	var created, revoked bool
	for _, e := range all {
		d := strings.Join(e.Detail, " ")
		created = created || (e.Action == "create-key" && strings.Contains(d, "Lamps"))
		revoked = revoked || (e.Action == "revoke-key" && strings.Contains(d, "Lamps"))
	}
	if !created || !revoked {
		t.Errorf("audit: created %v, revoked %v", created, revoked)
	}
}
