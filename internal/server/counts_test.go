package server

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/richarddeweerd/esp-manager-server/internal/store"
)

func counted(t *testing.T, s *Server, kind, subject string) int64 {
	t.Helper()
	if err := s.counts.Flush(context.Background(), s.db); err != nil {
		t.Fatal(err)
	}
	var n int64
	s.db.QueryRow(`SELECT coalesce(sum(count), 0) FROM daily_counts WHERE kind = ? AND subject = ?`, kind, subject).Scan(&n)
	return n
}

func TestFetchesAreCounted(t *testing.T) {
	f := newFixture(t)
	for range 3 {
		f.do("GET", "/thermostat/stable.json")
	}
	f.do("HEAD", "/thermostat/stable.json")
	f.do("GET", "/thermostat/beta.json") // no release there: not a fetch
	if n := counted(t, f.s, store.CountManifest, "stable"); n != 3 {
		t.Errorf("Manifest fetches %d, want 3 (HEAD doesn't count)", n)
	}
	if n := counted(t, f.s, store.CountManifest, "beta"); n != 0 {
		t.Errorf("a 404 was counted: %d", n)
	}

	image := "/thermostat/images/" + f.sha + ".bin"
	f.do("GET", image)
	f.do("HEAD", image)
	f.do("GET", image, "If-None-Match", `"`+f.sha+`"`)
	f.do("GET", image, "Range", "bytes=0-99")
	if n := counted(t, f.s, store.CountImage, f.sha); n != 1 {
		t.Errorf("image downloads %d, want 1 (only the whole GET)", n)
	}

	// A token the device lacks: nothing served, nothing counted.
	store.SetDeviceToken(context.Background(), f.s.db, f.product, "a-device-token-123", "test")
	f.do("GET", "/thermostat/stable.json")
	if n := counted(t, f.s, store.CountManifest, "stable"); n != 3 {
		t.Errorf("a refused fetch was counted: %d", n)
	}
	// No addresses: the table has no column for one.
	rows, _ := f.s.db.Query(`SELECT name FROM pragma_table_info('daily_counts')`)
	defer rows.Close()
	for rows.Next() {
		var col string
		rows.Scan(&col)
		if strings.Contains(col, "addr") || strings.Contains(col, "ip") {
			t.Errorf("daily_counts has a column %q", col)
		}
	}
}

func TestCountsAreWrittenWhenTheServerStops(t *testing.T) {
	f := newFixture(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- f.s.Serve(ctx, ln) }()
	res, err := http.Get("http://" + ln.Addr().String() + "/thermostat/stable.json")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	var n int64
	f.s.db.QueryRow(`SELECT coalesce(sum(count), 0) FROM daily_counts`).Scan(&n)
	if n != 1 {
		t.Errorf("after stopping, %d fetches are stored, want 1", n)
	}
}

func TestTheProductPageShowsCounts(t *testing.T) {
	f, b := newAdminFixture(t)
	f.upload(newRelease("1.0.0", "image one"), "stable")
	b.login()
	sha := releaseSHA(t, f, "1.0.0")
	day := store.Day(time.Now())
	old := store.Day(time.Now().AddDate(0, 0, -10))
	for _, q := range []struct {
		day, kind, subject string
		n                  int
	}{
		{day, store.CountManifest, "stable", 7}, {old, store.CountManifest, "stable", 20},
		{day, store.CountImage, sha, 2}, {old, store.CountImage, sha, 5},
	} {
		if _, err := f.s.db.Exec(`INSERT INTO daily_counts (day, product_id, kind, subject, count) VALUES (?, ?, ?, ?, ?)`,
			q.day, f.product.ID, q.kind, q.subject, q.n); err != nil {
			t.Fatal(err)
		}
	}
	expectPage(t, b.get("/admin/products/thermostat"), http.StatusOK,
		"7 checks today · 7 this week · 27 in 30 days", "2 / 7")
}

func releaseSHA(t *testing.T, f *uploadFixture, version string) string {
	t.Helper()
	var sha string
	if err := f.s.db.QueryRow(`SELECT sha256 FROM releases WHERE version = ?`, version).Scan(&sha); err != nil {
		t.Fatal(err)
	}
	return sha
}

func TestTheAuditLogPage(t *testing.T) {
	f, b := newAdminFixture(t)
	expectRedirect(t, b.get("/admin/audit"), "/login?next=%2Fadmin%2Faudit")
	b.login()
	f.upload(newRelease("1.0.0", "image one"), "stable")
	ctx := context.Background()
	heater, err := store.CreateProduct(ctx, f.s.db, "heater", publicPEM(t, f.signer), 0, "Ann <ann@example.com>")
	if err != nil {
		t.Fatal(err)
	}

	page := b.get("/admin/audit")
	expectPage(t, page, http.StatusOK, "Audit log", ">upload<", "create-product", "Ann &lt;ann@example.com&gt;",
		"version: 1.0.0", localActor, ">login<")
	expectPage(t, b.get("/admin/audit?product=heater"), http.StatusOK, "create-product")
	if strings.Contains(b.get("/admin/audit?product=heater").Body.String(), "version: 1.0.0") {
		t.Error("the heater page shows thermostat's upload")
	}
	expectPage(t, b.get("/admin/audit?before=abc"), http.StatusBadRequest)
	expectPage(t, b.get("/admin/audit?product=No%20Such"), http.StatusNotFound)

	// More than a page: the first page links to the next, which starts where it left off.
	for i := range auditPageSize + 5 {
		if err := store.UpdateInstallPage(ctx, f.s.db, heater, "offer", fmt.Sprintf("channel:ch-%03d", i), "Ann"); err != nil {
			t.Fatal(err)
		}
	}
	first := b.get("/admin/audit?product=heater").Body.String()
	if strings.Count(first, "public-install-offer") != auditPageSize {
		t.Errorf("the first page has %d entries", strings.Count(first, "public-install-offer"))
	}
	i := strings.Index(first, `href="/admin/audit?before=`)
	if i < 0 {
		t.Fatal("no link to older entries")
	}
	link := first[i+len(`href="`):]
	link = strings.ReplaceAll(link[:strings.Index(link, `"`)], "&amp;", "&")
	if u, _ := url.Parse(link); u.Query().Get("product") != "heater" {
		t.Errorf("the next page forgets the product: %s", link)
	}
	second := b.get(link).Body.String()
	if !strings.Contains(second, "ch-004") || strings.Contains(second, fmt.Sprintf("ch-%03d", auditPageSize+4)) ||
		!strings.Contains(second, "create-product") {
		t.Error("the second page doesn't continue from the first")
	}
}
