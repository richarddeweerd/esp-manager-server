package store

import (
	"testing"
	"time"
)

func TestCounter(t *testing.T) {
	db := testDB(t)
	p := testProduct(t, db, "thermostat")
	gone := testProduct(t, db, "heater")
	c := NewCounter()
	now := time.Date(2026, 3, 10, 23, 59, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	c.Add(p.ID, CountManifest, "stable")
	c.Add(p.ID, CountManifest, "stable")
	c.Add(gone.ID, CountManifest, "stable")
	if _, err := db.Exec(`DELETE FROM products WHERE id = ?`, gone.ID); err != nil {
		t.Fatal(err)
	}
	if err := c.Flush(ctx, db); err != nil {
		t.Fatalf("a deleted product's counts stop the rest: %v", err)
	}
	now = now.Add(2 * time.Minute) // the next UTC day
	c.Add(p.ID, CountManifest, "stable")
	c.Add(p.ID, CountImage, sha('a'))
	if err := c.Flush(ctx, db); err != nil {
		t.Fatal(err)
	}
	c.Add(p.ID, CountManifest, "stable")
	c.Flush(ctx, db) // adds to the row already there

	got, err := ProductCounts(ctx, db, p.ID, CountManifest, now)
	if err != nil {
		t.Fatal(err)
	}
	if want := (Counts{Today: 2, Week: 4, Month: 4, All: 4}); got["stable"] != want {
		t.Errorf("stable %+v, want %+v", got["stable"], want)
	}
	images, _ := ProductCounts(ctx, db, p.ID, CountImage, now)
	if images[sha('a')].All != 1 || len(images) != 1 {
		t.Errorf("images %+v", images)
	}
	// 10 days later it's in the month, not the week.
	later, _ := ProductCounts(ctx, db, p.ID, CountManifest, now.AddDate(0, 0, 10))
	if want := (Counts{Month: 4, All: 4}); later["stable"] != want {
		t.Errorf("10 days later %+v, want %+v", later["stable"], want)
	}

	// Writing fails: the counts wait for the next try.
	c.Add(p.ID, CountManifest, "beta")
	closed := testDB(t)
	closed.Close()
	if err := c.Flush(ctx, closed); err == nil {
		t.Fatal("flushing into a closed database worked")
	}
	if err := c.Flush(ctx, db); err != nil {
		t.Fatal(err)
	}
	if got, _ := ProductCounts(ctx, db, p.ID, CountManifest, now); got["beta"].All != 1 {
		t.Errorf("counts were lost when a write failed: %+v", got["beta"])
	}
}

func TestPurge(t *testing.T) {
	db := testDB(t)
	p := testProduct(t, db, "thermostat")
	now := time.Now()
	for _, day := range []time.Time{now, now.Add(-Retention + 24*time.Hour), now.Add(-Retention - 24*time.Hour)} {
		db.Exec(`INSERT INTO daily_counts (day, product_id, kind, subject, count) VALUES (?, ?, 'manifest', 'stable', 1)`,
			Day(day), p.ID)
		db.Exec(`INSERT INTO audit_log (at, actor, action) VALUES (?, 'x', 'y')`, day.Unix())
	}
	if err := Purge(ctx, db, now); err != nil {
		t.Fatal(err)
	}
	var counts, audits int
	db.QueryRow(`SELECT count(*) FROM daily_counts`).Scan(&counts)
	db.QueryRow(`SELECT count(*) FROM audit_log WHERE actor = 'x'`).Scan(&audits)
	if counts != 2 || audits != 2 {
		t.Errorf("after purging: %d counts, %d audit entries; want 2 of each", counts, audits)
	}
}

func TestAuditDetails(t *testing.T) {
	got := detailPairs(`{"version":"1.0.0","channels":["beta","stable"],"required":true,"empty":""}`)
	want := []string{"channels: beta, stable", "required: true", "version: 1.0.0"}
	if len(got) != len(want) {
		t.Fatalf("%q", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%q, want %q", got, want)
		}
	}
}
