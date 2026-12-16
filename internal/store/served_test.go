package store

import (
	"errors"
	"fmt"
	"strconv"
	"testing"
	"time"
)

func TestOffers(t *testing.T) {
	db := testDB(t)
	p := testProduct(t, db, "thermostat")
	if _, err := ChannelOffer(ctx, db, p.ID, "stable"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a channel that serves nothing: %v", err)
	}
	if _, err := InstallPageOffer(ctx, db, p); !errors.Is(err, ErrNotFound) {
		t.Errorf("an install page with nothing to offer: %v", err)
	}
	release(t, db, p, "stable", "1.0.0", sha('a'))
	m := fmt.Sprintf(`{"version":"1.1.0","url":"x.bin","size":10,"sha256":"%s"}`, sha('b'))
	if _, err := Publish(ctx, db, NewRelease{Product: p, Channel: "stable", Version: "1.1.0", SHA256: sha('b'), Size: 10,
		Manifest: m, UploadedBy: "test", Factory: &FactoryImage{AppSHA256: sha('b'), SHA256: sha('f'), Size: 20, Chip: "ESP32"}},
		func() error { return nil }); err != nil {
		t.Fatal(err)
	}

	o, err := ChannelOffer(ctx, db, p.ID, "stable")
	if err != nil || o.Release.Version != "1.1.0" || o.Factory == nil || o.Factory.Chip != "ESP32" {
		t.Fatalf("the channel's offer: %+v %v", o, err)
	}
	if r, err := ServedRelease(ctx, db, p.ID, "stable"); err != nil || r.ID != o.Release.ID || !r.Current {
		t.Errorf("served %+v %v", r, err)
	}
	// Pinned to 1.0.0, which has no factory image: offered, but without one.
	channels, _ := Channels(ctx, db, p.ID)
	old := channels[0].History[1]
	if err := UpdateInstallPage(ctx, db, p, "offer", "release:"+strconv.FormatInt(old.ID, 10), "Ann"); err != nil {
		t.Fatal(err)
	}
	if o, err := InstallPageOffer(ctx, db, p); err != nil || o.Release.Version != "1.0.0" || o.Factory != nil {
		t.Errorf("the pinned offer: %+v %v", o, err)
	}
	// Make current reports what the channel served before.
	if previous, err := MakeCurrent(ctx, db, p, old.ID, "Ann"); err != nil || previous != "1.1.0" {
		t.Errorf("MakeCurrent: %q %v", previous, err)
	}
}

func TestInstallCountsForTheOffer(t *testing.T) {
	db := testDB(t)
	p := testProduct(t, db, "thermostat")
	c := NewCounter()
	for _, id := range []string{"7", "7", "8"} {
		c.Add(p.ID, CountInstall, id)
	}
	c.Add(p.ID, CountManifest, "stable")
	if err := c.Flush(ctx, db); err != nil {
		t.Fatal(err)
	}
	offered, all, err := InstallCounts(ctx, db, p.ID, 7, time.Now())
	if err != nil || offered.Today != 2 || all.Today != 3 || all.All != 3 {
		t.Errorf("offered %+v, all %+v, %v", offered, all, err)
	}
	if offered, _, _ := InstallCounts(ctx, db, p.ID, 0, time.Now()); offered.All != 0 {
		t.Errorf("nothing offered: %+v", offered)
	}
}
