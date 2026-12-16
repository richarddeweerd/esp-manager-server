package store

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestGroups(t *testing.T) {
	db := testDB(t)
	thermostat := testProduct(t, db, "thermostat-r1")
	testProduct(t, db, "heater")

	for _, bad := range []string{"", "  ", strings.Repeat("x", MaxGroupName+1), "tab\there"} {
		var input *BadInput
		if _, err := CreateGroup(ctx, db, bad, "", "Ann"); !errors.As(err, &input) {
			t.Errorf("name %q: %v", bad, err)
		}
	}
	g, err := CreateGroup(ctx, db, "  Thermostats ", "Every revision", "Ann")
	if err != nil || g.Name != "Thermostats" {
		t.Fatalf("CreateGroup: %+v %v", g, err)
	}
	if _, err := CreateGroup(ctx, db, "thermostats", "", "Ann"); !errors.Is(err, ErrGroupExists) {
		t.Errorf("the same name in other case: %v", err)
	}
	other, _ := CreateGroup(ctx, db, "Heaters", "", "Ann")

	// One group per product; 0 is none.
	if _, err := SetProductGroup(ctx, db, thermostat, g.ID, "Ann"); err != nil || thermostat.GroupID != g.ID {
		t.Fatalf("SetProductGroup: %v", err)
	}
	if _, err := SetProductGroup(ctx, db, thermostat, 999, "Ann"); !errors.Is(err, ErrNotFound) {
		t.Errorf("an unknown group: %v", err)
	}
	if p, _ := ProductByName(ctx, db, "thermostat-r1"); p.GroupID != g.ID {
		t.Errorf("stored group %d", p.GroupID)
	}
	list, err := ListProducts(ctx, db, time.Now())
	if err != nil || list[0].GroupID != 0 || list[1].GroupID != g.ID {
		t.Fatalf("ListProducts: %+v %v", list, err)
	}

	// Renaming: not to another group's name, and the audit log keeps the old one.
	if err := UpdateGroup(ctx, db, other.ID, "THERMOSTATS", "", "Ann"); !errors.Is(err, ErrGroupExists) {
		t.Errorf("renaming to a taken name: %v", err)
	}
	if err := UpdateGroup(ctx, db, g.ID, "thermostats", "All revisions", "Ann"); err != nil {
		t.Errorf("changing a group's own name's case: %v", err)
	}
	if got, err := GroupByName(ctx, db, "Thermostats"); err != nil || got.Name != "thermostats" || got.Description != "All revisions" {
		t.Errorf("GroupByName: %+v %v", got, err)
	}

	// Only an empty group can be deleted.
	if err := DeleteGroup(ctx, db, g.ID, "Ann"); !errors.Is(err, ErrGroupNotEmpty) {
		t.Errorf("deleting a group with products: %v", err)
	}
	SetProductGroup(ctx, db, thermostat, 0, "Ann")
	if err := DeleteGroup(ctx, db, g.ID, "Ann"); err != nil {
		t.Fatal(err)
	}
	if groups, _ := Groups(ctx, db); len(groups) != 1 || groups[0].Name != "Heaters" {
		t.Errorf("groups left: %+v", groups)
	}

	var n int
	db.QueryRow(`SELECT count(*) FROM audit_log WHERE action IN
		('create-group', 'update-group', 'delete-group', 'set-group')`).Scan(&n)
	if n != 6 {
		t.Errorf("%d group changes in the audit log, want 6", n)
	}
}

func TestProductListCountsFetchesOfThirtyDays(t *testing.T) {
	db := testDB(t)
	p := testProduct(t, db, "thermostat-r1")
	now := time.Now()
	for _, d := range []struct {
		day   time.Time
		count int
	}{{now, 3}, {now.AddDate(0, 0, -29), 4}, {now.AddDate(0, 0, -30), 100}} {
		db.Exec(`INSERT INTO daily_counts (product_id, day, kind, subject, count) VALUES (?, ?, ?, 'stable', ?)`,
			p.ID, Day(d.day), CountManifest, d.count)
	}
	db.Exec(`INSERT INTO daily_counts (product_id, day, kind, subject, count) VALUES (?, ?, ?, 'x', 50)`,
		p.ID, Day(now), CountImage)
	list, err := ListProducts(ctx, db, now)
	if err != nil || list[0].Fetches != 7 {
		t.Errorf("fetches %+v %v, want 7", list, err)
	}
}
