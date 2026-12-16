package store

import (
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestInstallPage(t *testing.T) {
	db := testDB(t)
	p := testProduct(t, db, "thermostat")
	if p.Install.On() || p.Install.Channel != "stable" || p.Install.ReleaseID != 0 {
		t.Fatalf("a new product's page: %+v", p.Install)
	}
	release(t, db, p, "stable", "1.0.0", sha('a'))
	release(t, db, p, "stable", "1.1.0", sha('b'))
	release(t, db, p, "beta", "1.2.0-beta.1", sha('c'))

	// Off: no link finds it, and it still knows what it would offer.
	got, err := ProductByName(ctx, db, "thermostat")
	if err != nil || got.Install.On() || got.Install.Channel != "stable" {
		t.Fatalf("%+v %v", got, err)
	}
	if r, err := OfferedRelease(ctx, db, got); err != nil || r.Version != "1.1.0" {
		t.Fatalf("offered %+v %v", r, err)
	}

	// On, following stable.
	if s := NewInstallSlug(); len(s) != 32 || s == NewInstallSlug() {
		t.Fatalf("slug %q", s)
	}
	var bad *BadInput
	if err := UpdateInstallPage(ctx, db, p, "new-link", "", "Ann"); !errors.As(err, &bad) {
		t.Errorf("a new link while off: %v", err)
	}
	if err := UpdateInstallPage(ctx, db, p, "on", "", "Ann"); err != nil {
		t.Fatal(err)
	}
	slug := p.Install.Slug
	if err := UpdateInstallPage(ctx, db, p, "on", "", "Ann"); err != nil || p.Install.Slug != slug {
		t.Errorf("on again changed the link: %v", err)
	}
	got, err = ProductByInstallSlug(ctx, db, slug)
	if err != nil || got.Name != "thermostat" || got.Install.Slug != slug {
		t.Fatalf("by slug: %+v %v", got, err)
	}
	for _, bad := range []string{"", "thermostat", slug[:31], slug + "0", NewInstallSlug()} {
		if _, err := ProductByInstallSlug(ctx, db, bad); !errors.Is(err, ErrNotFound) {
			t.Errorf("slug %q: %v", bad, err)
		}
	}
	// It follows the channel.
	release(t, db, p, "stable", "1.3.0", sha('d'))
	if r, _ := OfferedRelease(ctx, db, got); r.Version != "1.3.0" {
		t.Errorf("following stable offers %s", r.Version)
	}

	// Another channel, then a pinned release.
	for _, offer := range []string{"", "channel:no spaces", "release:abc", "release:0", "other:1"} {
		if err := UpdateInstallPage(ctx, db, p, "offer", offer, "Ann"); !errors.As(err, &bad) {
			t.Errorf("offer %q: %v", offer, err)
		}
	}
	if err := UpdateInstallPage(ctx, db, p, "offer", "channel:beta", "Ann"); err != nil {
		t.Fatal(err)
	}
	if r, _ := OfferedRelease(ctx, db, p); r.Version != "1.2.0-beta.1" {
		t.Errorf("beta offers %s", r.Version)
	}
	channels, _ := Channels(ctx, db, p.ID)
	var old *Release
	for _, c := range channels {
		for _, r := range c.History {
			if r.Version == "1.0.0" {
				old = r
			}
		}
	}
	UpdateInstallPage(ctx, db, p, "offer", "channel:stable", "Ann")
	pin := "release:" + strconv.FormatInt(old.ID, 10)
	if err := UpdateInstallPage(ctx, db, p, "offer", pin, "Ann"); err != nil {
		t.Fatal(err)
	}
	if r, _ := OfferedRelease(ctx, db, p); r.Version != "1.0.0" {
		t.Errorf("pinned offers %s", r.Version)
	}
	// Another product's release can't be pinned.
	other := testProduct(t, db, "heater")
	if err := UpdateInstallPage(ctx, db, other, "offer", pin, "Ann"); !errors.As(err, &bad) || !strings.Contains(err.Error(), "heater") {
		t.Errorf("pinning another product's release: %v", err)
	}
	if err := UpdateInstallPage(ctx, db, p, "sideways", "", "Ann"); !errors.As(err, &bad) {
		t.Errorf("an unknown action: %v", err)
	}

	// The pinned release can't be deleted while the page is on.
	remove := func(string) error { return nil }
	if err := DeleteRelease(ctx, db, p, old.ID, "Ann", remove); !errors.Is(err, ErrOffered) {
		t.Errorf("deleting the offered release: %v", err)
	}
	// Off: the settings stay, and deleting the pinned release makes the page follow stable again.
	if err := UpdateInstallPage(ctx, db, p, "off", "", "Ann"); err != nil {
		t.Fatal(err)
	}
	if _, err := ProductByInstallSlug(ctx, db, slug); !errors.Is(err, ErrNotFound) {
		t.Errorf("an old link still works: %v", err)
	}
	if err := DeleteRelease(ctx, db, p, old.ID, "Ann", remove); err != nil {
		t.Fatal(err)
	}
	got, _ = ProductByName(ctx, db, "thermostat")
	if got.Install.ReleaseID != 0 || got.Install.Channel != "stable" {
		t.Errorf("after deleting the pinned release: %+v", got.Install)
	}

	var audits int
	db.QueryRow(`SELECT count(*) FROM audit_log WHERE action LIKE 'public-install-%' AND product = 'thermostat'`).Scan(&audits)
	if audits != 6 { // on twice, three offers, off; refusals leave none
		t.Errorf("%d audit entries, want 6", audits)
	}
	if CheckProductName("install") == nil {
		t.Error("install can be a product name")
	}
}

func TestInstallCounts(t *testing.T) {
	db := testDB(t)
	p := testProduct(t, db, "thermostat")
	c := NewCounter()
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	c.Add(p.ID, CountInstall, "7")
	c.Add(p.ID, CountInstall, "7")
	if err := c.Flush(ctx, db); err != nil {
		t.Fatal(err)
	}
	counts, err := ProductCounts(ctx, db, p.ID, CountInstall, now)
	if err != nil || counts["7"].Today != 2 {
		t.Fatalf("%+v %v", counts, err)
	}
}
