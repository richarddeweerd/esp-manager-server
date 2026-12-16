package store

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "server.db"), "wal")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func testProduct(t *testing.T, db *sql.DB, name string) *Product {
	t.Helper()
	pem, err := os.ReadFile(filepath.Join("..", "manifest", "testdata", "public.pem"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := CreateProduct(ctx, db, name, string(pem), 0, "test")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// release publishes version on channel with the image sha (any 64 hex digits).
func release(t *testing.T, db *sql.DB, p *Product, channel, version, sha string) {
	t.Helper()
	m := fmt.Sprintf(`{"version":"%s","url":"x.bin","size":10,"sha256":"%s","notes":"Notes for %s"}`, version, sha, version)
	if _, err := Publish(ctx, db, NewRelease{Product: p, Channel: channel, Version: version, SHA256: sha,
		Size: 10, Manifest: m, UploadedBy: "test"}, func() error { return nil }); err != nil {
		t.Fatalf("publishing %s on %s: %v", version, channel, err)
	}
}

func sha(c byte) string {
	b := make([]byte, 64)
	for i := range b {
		b[i] = c
	}
	return string(b)
}

func TestSessions(t *testing.T) {
	db := testDB(t)
	u, err := LoginUser(ctx, db, UserOIDC, "https://auth.example.com", "sub-1", "Ann", "ann@example.com")
	if err != nil {
		t.Fatal(err)
	}
	again, err := LoginUser(ctx, db, UserOIDC, "https://auth.example.com", "sub-1", "Ann B", "ann@example.com")
	if err != nil || again.ID != u.ID {
		t.Fatalf("a second login made another user: %v %v", again, err)
	}
	other, _ := LoginUser(ctx, db, UserOIDC, "https://other.example.com", "sub-1", "", "")
	if other.ID == u.ID {
		t.Error("the same subject from another issuer is the same user")
	}

	id, s, err := CreateSession(ctx, db, again)
	if err != nil || len(id) != 64 || len(s.CSRF) != 64 {
		t.Fatalf("session %q %+v %v", id, s, err)
	}
	var stored int
	db.QueryRow(`SELECT count(*) FROM sessions WHERE id_sha256 = ?`, id).Scan(&stored)
	if stored != 0 {
		t.Error("the session ID is stored as is, not hashed")
	}
	got, err := SessionByID(ctx, db, id)
	if err != nil || got.User.ID != u.ID || got.User.Name != "Ann B" || got.CSRF != s.CSRF {
		t.Fatalf("SessionByID: %+v %v", got, err)
	}
	if got.User.Actor() != "Ann B <ann@example.com>" {
		t.Errorf("actor %q", got.User.Actor())
	}
	if _, err := SessionByID(ctx, db, id[:63]+"0"); !errors.Is(err, ErrNotFound) && id[63] != '0' {
		t.Errorf("a wrong ID: %v", err)
	}
	if _, err := SessionByID(ctx, db, "short"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a short ID: %v", err)
	}

	// Idle for longer than SessionIdle: gone.
	db.Exec(`UPDATE sessions SET last_seen_at = ?`, time.Now().Add(-SessionIdle-time.Minute).Unix())
	if _, err := SessionByID(ctx, db, id); !errors.Is(err, ErrNotFound) {
		t.Errorf("an idle session still works: %v", err)
	}

	// Used a minute ago but started more than SessionMaxAge ago: gone, so the next login checks the
	// group again.
	id, _, _ = CreateSession(ctx, db, u)
	db.Exec(`UPDATE sessions SET created_at = ?, last_seen_at = ?`,
		time.Now().Add(-SessionMaxAge-time.Minute).Unix(), time.Now().Add(-time.Minute).Unix())
	if _, err := SessionByID(ctx, db, id); !errors.Is(err, ErrNotFound) {
		t.Errorf("a session past its maximum age still works: %v", err)
	}

	// Used a minute ago: still there, and last_seen_at moves on.
	id, _, _ = CreateSession(ctx, db, u)
	old := time.Now().Add(-SessionIdle + time.Hour).Unix()
	db.Exec(`UPDATE sessions SET last_seen_at = ?`, old)
	if _, err := SessionByID(ctx, db, id); err != nil {
		t.Fatal(err)
	}
	var seen int64
	db.QueryRow(`SELECT last_seen_at FROM sessions`).Scan(&seen)
	if seen <= old {
		t.Error("using a session doesn't keep it alive")
	}

	if err := DeleteSession(ctx, db, id); err != nil {
		t.Fatal(err)
	}
	if _, err := SessionByID(ctx, db, id); !errors.Is(err, ErrNotFound) {
		t.Errorf("a deleted session still works: %v", err)
	}

	local, _ := LoginUser(ctx, db, UserLocal, "", "admin", "", "")
	if local.Actor() != "admin (break-glass account)" || local.Display() != "admin" {
		t.Errorf("local user %q %q", local.Actor(), local.Display())
	}
}

func TestHistoryMakeCurrentAndDelete(t *testing.T) {
	db := testDB(t)
	p := testProduct(t, db, "thermostat")
	release(t, db, p, "stable", "1.0.0", sha('a'))
	release(t, db, p, "stable", "1.1.0", sha('b'))
	release(t, db, p, "beta", "1.1.0", sha('b'))
	release(t, db, p, "stable", "1.2.0", sha('c'))

	channels, err := Channels(ctx, db, p.ID)
	if err != nil || len(channels) != 2 || channels[0].Name != "beta" || channels[1].Name != "stable" {
		t.Fatalf("channels %+v %v", channels, err)
	}
	stable := channels[1]
	if stable.Current == nil || stable.Current.Version != "1.2.0" || len(stable.History) != 3 ||
		stable.History[0].Version != "1.2.0" || stable.History[2].Version != "1.0.0" ||
		stable.Current.Notes != "Notes for 1.2.0" || stable.Current.Size != 10 || stable.ChangedAt.IsZero() {
		t.Fatalf("stable %+v", stable)
	}
	old := stable.History[2]

	// Going back: 1.0.0 is served again, and the audit log says who did it.
	previous, err := MakeCurrent(ctx, db, p, old.ID, "Ann")
	if err != nil || previous != "1.2.0" {
		t.Fatalf("MakeCurrent: %q %v", previous, err)
	}
	cur, _ := ServedRelease(ctx, db, p.ID, "stable")
	if cur.Version != "1.0.0" {
		t.Errorf("stable serves %s", cur.Version)
	}
	var audits int
	db.QueryRow(`SELECT count(*) FROM audit_log WHERE action = 'make-current' AND actor = 'Ann'`).Scan(&audits)
	if audits != 1 {
		t.Error("Make current isn't in the audit log")
	}
	// Another product's release isn't this product's.
	other := testProduct(t, db, "heater")
	if _, err := MakeCurrent(ctx, db, other, old.ID, "Ann"); !errors.Is(err, ErrNotFound) {
		t.Errorf("another product's release: %v", err)
	}

	// A current release can't go; 1.2.0 can, and takes its image along.
	var removed []string
	remove := func(sha string) error { removed = append(removed, sha); return nil }
	if err := DeleteRelease(ctx, db, p, old.ID, "Ann", remove); !errors.Is(err, ErrCurrent) {
		t.Errorf("deleting the current release: %v", err)
	}
	newest := stable.History[0]
	if err := DeleteRelease(ctx, db, p, newest.ID, "Ann", remove); err != nil {
		t.Fatal(err)
	}
	if len(removed) != 1 || removed[0] != sha('c') {
		t.Errorf("removed images %v, want %s", removed, sha('c'))
	}
	if _, err := ImageSize(ctx, db, p.ID, sha('c')); !errors.Is(err, ErrNotFound) {
		t.Error("the unused image is still in the database")
	}
	// 1.1.0 on stable shares its image with beta's current release: the image stays.
	removed = nil
	if err := DeleteRelease(ctx, db, p, stable.History[1].ID, "Ann", remove); err != nil {
		t.Fatal(err)
	}
	if len(removed) != 0 {
		t.Errorf("an image beta still serves was removed: %v", removed)
	}
	if _, err := ReleaseByID(ctx, db, p.ID, newest.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("a deleted release: %v", err)
	}
	// The version can be uploaded again once it's gone.
	release(t, db, p, "stable", "1.2.0", sha('c'))
}

func TestListProductsAndKeys(t *testing.T) {
	db := testDB(t)
	p := testProduct(t, db, "thermostat")
	testProduct(t, db, "heater")
	release(t, db, p, "stable", "1.0.0", sha('a'))
	SetDeviceToken(ctx, db, p, "a-long-device-token", "test")
	list, err := ListProducts(ctx, db, time.Now())
	if err != nil || len(list) != 2 || list[0].Name != "heater" || list[1].Channels != 1 || !list[1].RequiresToken {
		t.Fatalf("products %+v %v", list, err)
	}

	_, info, err := CreateAPIKey(ctx, db, ProductKeys(p), "ci", " beta, ", "Ann")
	if err != nil || len(info.Channels) != 1 || info.Channels[0] != "beta" {
		t.Fatal(info, err)
	}
	id := info.ID
	var bad *BadInput
	if _, _, err := CreateAPIKey(ctx, db, ProductKeys(p), " ", "", "Ann"); !errors.As(err, &bad) {
		t.Errorf("no name: %v", err)
	}
	other := testProduct(t, db, "other")
	if err := RevokeAPIKey(ctx, db, ptr(ProductKeys(other)), id, "Ann"); !errors.Is(err, ErrNotFound) {
		t.Errorf("another product's key: %v", err)
	}
	if err := RevokeAPIKey(ctx, db, ptr(ProductKeys(p)), id, "Ann"); err != nil {
		t.Fatal(err)
	}
	if err := RevokeAPIKey(ctx, db, nil, id, "Ann"); !errors.Is(err, ErrRevoked) {
		t.Errorf("twice: %v", err)
	}
	keys, err := ListAPIKeys(ctx, db, ProductKeys(p))
	if err != nil || len(keys) != 1 || keys[0].Name != "ci" || keys[0].RevokedAt == nil ||
		len(keys[0].Channels) != 1 || keys[0].CreatedBy != "Ann" {
		t.Fatalf("keys %+v %v", keys, err)
	}
}

func TestDeviceTokens(t *testing.T) {
	db := testDB(t)
	p := testProduct(t, db, "thermostat")
	for _, bad := range []string{"short", "a long device token", "tab\tin-the-device-token", "non-ascii-tökén-for-devices", strings.Repeat("x", 257)} {
		var b *BadInput
		if err := SetDeviceToken(ctx, db, p, bad, "test"); !errors.As(err, &b) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if p.RequiresToken() {
		t.Fatal("a refused token was set")
	}
	if err := SetDeviceToken(ctx, db, p, strings.Repeat("x", 256), "someone"); err != nil || !p.RequiresToken() || !p.TokenMatches(strings.Repeat("x", 256)) {
		t.Fatalf("a valid token: %v", err)
	}
	if err := SetDeviceToken(ctx, db, p, "", "someone"); err != nil || p.RequiresToken() {
		t.Fatalf("clearing: %v", err)
	}
	// Audited in the same transaction, once per change and never for a refusal.
	var n int
	db.QueryRow(`SELECT count(*) FROM audit_log WHERE action = 'set-device-token' AND actor = 'someone'`).Scan(&n)
	if n != 2 {
		t.Errorf("%d audit entries", n)
	}
	db.QueryRow(`SELECT count(*) FROM audit_log WHERE action = 'set-device-token' AND actor = 'test'`).Scan(&n)
	if n != 0 {
		t.Errorf("%d audit entries for refusals", n)
	}
}

func ptr[T any](v T) *T { return &v }

func TestCreateProductChecksAndAudits(t *testing.T) {
	db := testDB(t)
	lamps, _ := CreateGroup(ctx, db, "Lamps", "", "Ann")
	var bad *BadInput
	var refused *Refused
	if _, err := CreateProduct(ctx, db, "No Caps", "", 0, "Ann"); !errors.As(err, &bad) {
		t.Errorf("a bad name: %v", err)
	}
	if _, err := CreateProduct(ctx, db, "admin", "", 0, "Ann"); !errors.As(err, &bad) {
		t.Errorf("a reserved name: %v", err)
	}
	p, err := CreateProduct(ctx, db, " lamp-r1 ", "", lamps.ID, "Ann")
	if err != nil || p.Name != "lamp-r1" || p.GroupID != lamps.ID {
		t.Fatalf("in a group: %+v %v", p, err)
	}
	if _, err := CreateProduct(ctx, db, "lamp-r1", "", 0, "Ann"); !errors.Is(err, ErrProductExists) || !errors.As(err, &refused) {
		t.Errorf("a name in use: %v", err)
	}
	// A group deleted meanwhile leaves the product in none.
	if p, err := CreateProduct(ctx, db, "lamp-r2", "", 999, "Ann"); err != nil || p.GroupID != 0 {
		t.Errorf("a missing group: %+v %v", p, err)
	}
	entries, _, _ := AuditLog(ctx, db, "lamp-r1", 0, 10)
	if len(entries) != 1 || entries[0].Action != "create-product" || entries[0].Actor != "Ann" ||
		!strings.Contains(strings.Join(entries[0].Detail, " "), "Lamps") {
		t.Errorf("audit %+v", entries)
	}
}

func TestRecordFlash(t *testing.T) {
	db := testDB(t)
	p := testProduct(t, db, "thermostat")
	release(t, db, p, "stable", "1.0.0", sha('a'))
	channels, _ := Channels(ctx, db, p.ID)
	id := channels[0].Current.ID
	var bad *BadInput
	for _, f := range []Flash{{Result: "maybe"}, {Result: "ok", MAC: "nope"}, {Result: "ok", Chip: "ESP32\n"},
		{Result: "failed", Error: strings.Repeat("x", 301)}} {
		if err := RecordFlash(ctx, db, p, id, f, "Ann"); !errors.As(err, &bad) {
			t.Errorf("%+v: %v", f, err)
		}
	}
	if err := RecordFlash(ctx, db, p, id+100, Flash{Result: "ok"}, "Ann"); !errors.Is(err, ErrNotFound) {
		t.Errorf("an unknown release: %v", err)
	}
	if err := RecordFlash(ctx, db, p, id, Flash{Result: "ok", Chip: "ESP32-S3", MAC: "AA:BB:CC:DD:EE:FF"}, "Ann"); err != nil {
		t.Fatal(err)
	}
	entries, _, _ := AuditLog(ctx, db, "thermostat", 0, 10)
	if d := strings.Join(entries[0].Detail, " "); entries[0].Action != "flash-device" || !strings.Contains(d, "aa:bb:cc:dd:ee:ff") ||
		!strings.Contains(d, "1.0.0") {
		t.Errorf("audit %+v", entries[0])
	}
}
