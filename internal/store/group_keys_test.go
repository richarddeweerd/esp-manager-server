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
	bare, err := CreateProduct(ctx, db, "lamp-r1", "  ")
	if err != nil || bare.PublicKeyPEM != "" {
		t.Fatalf("a product without a key: %+v %v", bare, err)
	}
	var bad *BadInput
	if _, err := CreateProduct(ctx, db, "lamp-bad", "not a key"); !errors.As(err, &bad) || !strings.Contains(err.Error(), "Public Key") {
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
	if err := SetProductGroup(ctx, db, bare, lamps.ID, "Ann"); err != nil || bare.PublicKeyPEM != "" {
		t.Fatalf("into a group without a key: %v", err)
	}
	if k := effect(bare); k.PEM != "" {
		t.Errorf("a group without a key gives none: %+v", k)
	}

	groupKey := newPublicKey(t)
	if err := SetGroupKey(ctx, db, lamps.ID, "nonsense", "Ann"); !errors.As(err, &bad) {
		t.Errorf("a broken group key: %v", err)
	}
	if err := SetGroupKey(ctx, db, 999, groupKey, "Ann"); !errors.Is(err, ErrNotFound) {
		t.Errorf("an unknown group: %v", err)
	}
	if err := SetGroupKey(ctx, db, lamps.ID, groupKey, "Ann"); err != nil {
		t.Fatal(err)
	}
	if g, _ := GroupByName(ctx, db, "lamps"); g.PublicKeyPEM != strings.TrimSpace(groupKey)+"\n" {
		t.Errorf("stored group key %q", g.PublicKeyPEM)
	}
	if k := effect(bare); k.PEM == "" || k.Group != "Lamps" {
		t.Errorf("the group's key: %+v", k)
	}
	// A product's own key wins.
	if err := SetProductGroup(ctx, db, own, lamps.ID, "Ann"); err != nil {
		t.Fatal(err)
	}
	if k := effect(own); k.Group != "" || k.PEM != own.PublicKeyPEM {
		t.Errorf("own key: %+v", k)
	}

	// Leaving the group keeps the group's key as the product's own, so its devices still accept
	// its releases; a product with its own key is unchanged.
	if err := SetProductGroup(ctx, db, bare, heaters.ID, "Ann"); err != nil {
		t.Fatal(err)
	}
	if k := effect(bare); k.Group != "" || k.PEM != strings.TrimSpace(groupKey)+"\n" {
		t.Errorf("after moving: %+v", k)
	}
	ownBefore := own.PublicKeyPEM
	if err := SetProductGroup(ctx, db, own, 0, "Ann"); err != nil || own.PublicKeyPEM != ownBefore {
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
	if err := SetGroupKey(ctx, db, lamps.ID, first, "Ann"); err != nil {
		t.Fatal(err)
	}
	r1, _ := CreateProduct(ctx, db, "lamp-r1", "")
	r2, _ := CreateProduct(ctx, db, "lamp-r2", "")
	own := testProduct(t, db, "lamp-own")
	for _, p := range []*Product{r1, r2, own} {
		if err := SetProductGroup(ctx, db, p, lamps.ID, "Ann"); err != nil {
			t.Fatal(err)
		}
	}
	users, err := GroupKeyUsers(ctx, db, lamps.ID)
	if err != nil || strings.Join(users, ",") != "lamp-r1,lamp-r2" {
		t.Errorf("GroupKeyUsers: %v %v", users, err)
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
	if err := SetGroupKey(ctx, db, lamps.ID, second, "Ann"); err != nil {
		t.Fatal(err)
	}
	if effect(r1) != second || effect(own) != own.PublicKeyPEM {
		t.Error("after changing the group's key")
	}
	if err := SetGroupKey(ctx, db, lamps.ID, "", "Ann"); err != nil || effect(r1) != "" {
		t.Errorf("removing the group's key: %v", err)
	}

	// A product's own key: set, changed, cleared back to the group's.
	SetGroupKey(ctx, db, lamps.ID, first, "Ann")
	if err := SetProductKey(ctx, db, r2, "junk", "Ann"); err == nil {
		t.Error("a broken key was stored")
	}
	if err := SetProductKey(ctx, db, r2, second, "Ann"); err != nil || effect(r2) != second {
		t.Errorf("own key: %v", err)
	}
	if p, _ := ProductByName(ctx, db, "lamp-r2"); p.PublicKeyPEM != second {
		t.Error("own key not stored")
	}
	if err := SetProductKey(ctx, db, r2, "", "Ann"); err != nil || effect(r2) != first {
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
	if groupChanges != 4 {
		t.Errorf("%d set-group-key entries, want 4", groupChanges)
	}
}

func TestGroupAPIKeys(t *testing.T) {
	db := testDB(t)
	lamps, _ := CreateGroup(ctx, db, "Lamps", "", "Ann")
	in := testProduct(t, db, "lamp-r1")
	out := testProduct(t, db, "heater")
	if err := SetProductGroup(ctx, db, in, lamps.ID, "Ann"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := CreateGroupAPIKey(ctx, db, lamps, "ci", []string{"no spaces"}, "Ann"); err == nil {
		t.Error("a bad channel was accepted")
	}
	token, id, err := CreateGroupAPIKey(ctx, db, lamps, "ci", []string{"beta"}, "Ann")
	if err != nil {
		t.Fatal(err)
	}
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
	productToken, productKey, _ := CreateAPIKey(ctx, db, in, "own", nil, "Ann")
	if pk, _ := AuthenticateAPIKey(ctx, db, productToken); pk.Covers(out) || !pk.Covers(in) {
		t.Error("a product key covers another product")
	}

	if g, err := APIKeyGroup(ctx, db, id); err != nil || g != lamps.ID {
		t.Errorf("APIKeyGroup: %d %v", g, err)
	}
	if _, err := APIKeyGroup(ctx, db, productKey); !errors.Is(err, ErrNotFound) {
		t.Errorf("APIKeyGroup of a product key: %v", err)
	}
	if keys, err := GroupAPIKeys(ctx, db, lamps.ID); err != nil || len(keys) != 1 || keys[0].ID != id {
		t.Errorf("GroupAPIKeys: %+v %v", keys, err)
	}
	if keys, _ := APIKeys(ctx, db, in.ID); len(keys) != 1 || keys[0].ID != productKey {
		t.Errorf("the product's own keys: %+v", keys)
	}
	if err := RevokeAPIKey(ctx, db, id, "Ann"); err != nil {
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
