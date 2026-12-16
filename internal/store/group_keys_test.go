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
	for _, in := range []string{"", "nonsense"} {
		if err := SetGroupKey(ctx, db, lamps.ID, in, "Ann"); !errors.As(err, &bad) {
			t.Errorf("group key %q: %v", in, err)
		}
	}
	if err := SetGroupKey(ctx, db, 999, groupKey, "Ann"); !errors.Is(err, ErrNotFound) {
		t.Errorf("an unknown group: %v", err)
	}
	if err := SetGroupKey(ctx, db, lamps.ID, groupKey, "Ann"); err != nil {
		t.Fatal(err)
	}
	if err := SetGroupKey(ctx, db, lamps.ID, newPublicKey(t), "Ann"); !errors.Is(err, ErrGroupHasKey) {
		t.Errorf("changing it needs the confirmation: %v", err)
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
