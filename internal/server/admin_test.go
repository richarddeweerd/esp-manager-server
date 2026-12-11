package server

import (
	"bytes"
	"context"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/richarddeweerd/esp-manager-server/internal/password"
	"github.com/richarddeweerd/esp-manager-server/internal/store"
)

const adminPassword = "correct horse battery staple"

// testAdminHash is set up once: hashing is deliberately slow.
var testAdminHash = func() *password.Hash {
	h, err := password.New(adminPassword)
	if err != nil {
		panic(err)
	}
	return h
}()

// browser keeps cookies like a browser would, and the CSRF token of the last page it read.
type browser struct {
	t       *testing.T
	s       *Server
	cookies map[string]string
	csrf    string
	// header is added to every request.
	header http.Header
}

var csrfField = regexp.MustCompile(`name="csrf" value="([0-9a-f]+)"`)

func newBrowser(t *testing.T, s *Server) *browser {
	return &browser{t: t, s: s, cookies: map[string]string{}, header: http.Header{}}
}

func (b *browser) do(r *http.Request) *httptest.ResponseRecorder {
	b.t.Helper()
	for k, v := range b.cookies {
		r.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	for k, v := range b.header {
		r.Header[k] = v
	}
	rec := httptest.NewRecorder()
	b.s.Handler().ServeHTTP(rec, r)
	for _, c := range rec.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c.Value
		}
	}
	if m := csrfField.FindStringSubmatch(rec.Body.String()); m != nil {
		b.csrf = m[1]
	}
	return rec
}

func (b *browser) get(path string) *httptest.ResponseRecorder {
	return b.do(httptest.NewRequest("GET", path, nil))
}

// post sends a form; the page's CSRF token goes along unless values has one.
func (b *browser) post(path string, values url.Values) *httptest.ResponseRecorder {
	if values == nil {
		values = url.Values{}
	}
	if _, ok := values["csrf"]; !ok {
		values.Set("csrf", b.csrf)
	}
	r := httptest.NewRequest("POST", path, strings.NewReader(values.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return b.do(r)
}

// upload sends the admin interface's upload form, as a browser does: an empty file field when
// no image is chosen.
func (b *browser) upload(product, channel string, manifest []byte, image []byte, csrf string) *httptest.ResponseRecorder {
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	mw.WriteField("csrf", csrf)
	mw.WriteField("channel", channel)
	w, _ := mw.CreateFormFile("manifest", "stable.json")
	w.Write(manifest)
	name := "firmware.bin"
	if image == nil {
		name = ""
	}
	w, _ = mw.CreateFormFile("image", name)
	w.Write(image)
	mw.Close()
	r := httptest.NewRequest("POST", "/admin/products/"+product+"/releases", &body)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	return b.do(r)
}

func (b *browser) login() {
	b.t.Helper()
	b.get("/login")
	rec := b.post("/login", url.Values{"user": {"admin"}, "password": {adminPassword}})
	if rec.Code != http.StatusSeeOther {
		b.t.Fatalf("login: %d %s", rec.Code, rec.Body)
	}
	b.get("/admin/products")
}

func expectPage(t *testing.T, rec *httptest.ResponseRecorder, status int, contains ...string) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("got %d, want %d: %s", rec.Code, status, rec.Body)
	}
	for _, c := range contains {
		if !strings.Contains(rec.Body.String(), c) {
			t.Errorf("the page lacks %q:\n%s", c, rec.Body)
		}
	}
}

func expectRedirect(t *testing.T, rec *httptest.ResponseRecorder, to string) {
	t.Helper()
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != to {
		t.Fatalf("got %d to %q, want a redirect to %q: %s", rec.Code, rec.Header().Get("Location"), to, rec.Body)
	}
}

func newAdminFixture(t *testing.T) (*uploadFixture, *browser) {
	f := newUploadFixture(t)
	f.s.cfg.AdminUser, f.s.cfg.AdminPassword = "admin", testAdminHash
	return f, newBrowser(t, f.s)
}

func auditCount(t *testing.T, s *Server, action, actor string) int {
	var n int
	s.db.QueryRow(`SELECT count(*) FROM audit_log WHERE action = ? AND actor = ?`, action, actor).Scan(&n)
	return n
}

const localActor = "admin (break-glass account)"

func TestPagesNeedALogin(t *testing.T) {
	_, b := newAdminFixture(t)
	expectRedirect(t, b.get("/admin/products/thermostat"), "/login?next=%2Fadmin%2Fproducts%2Fthermostat")
	expectRedirect(t, b.get("/admin"), "/admin/products")
	for _, path := range []string{"/admin/products", "/admin/products/thermostat/token",
		"/admin/products/thermostat/keys", "/logout"} {
		if rec := b.post(path, url.Values{"name": {"x"}}); rec.Code != http.StatusForbidden {
			t.Errorf("POST %s without a session: %d", path, rec.Code)
		}
	}
	// A made-up session cookie is no session.
	b.cookies[sessionCookie] = strings.Repeat("ab", 32)
	expectRedirect(t, b.get("/admin/products"), "/login?next=%2Fadmin%2Fproducts")
}

func TestLocalLoginAndLogout(t *testing.T) {
	f, b := newAdminFixture(t)
	rec := b.get("/login?next=/admin/products/thermostat")
	expectPage(t, rec, 200, "break-glass account", `name="next" value="/admin/products/thermostat"`)
	if strings.Contains(rec.Body.String(), "single sign-on") {
		t.Error("the page offers single sign-on without OIDC")
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "default-src 'none'") {
		t.Errorf("CSP %q", rec.Header().Get("Content-Security-Policy"))
	}

	rec = b.post("/login", url.Values{"user": {"admin"}, "password": {"wrong"}, "next": {"/admin/products/thermostat"}})
	expectPage(t, rec, http.StatusUnauthorized, "Wrong user or password.")
	if _, ok := b.cookies[sessionCookie]; ok {
		t.Fatal("a wrong password gave a session")
	}
	rec = b.post("/login", url.Values{"user": {"root"}, "password": {adminPassword}})
	expectPage(t, rec, http.StatusUnauthorized, "Wrong user or password.")

	rec = b.post("/login", url.Values{"user": {"admin"}, "password": {adminPassword}, "next": {"/admin/products/thermostat"}})
	expectRedirect(t, rec, "/admin/products/thermostat")
	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookie {
			cookie = c
		}
	}
	if cookie == nil || !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode ||
		cookie.Path != "/" || cookie.Domain != "" || len(cookie.Value) != 64 {
		t.Fatalf("session cookie %+v", cookie)
	}
	expectPage(t, b.get("/admin/products/thermostat"), 200, "thermostat", "Log out")
	if auditCount(t, f.s, "login", localActor) != 1 {
		t.Error("the login isn't in the audit log")
	}
	if strings.Contains(b.get("/login").Header().Get("Location"), "login") {
		t.Error("the login page doesn't send a logged-in browser on")
	}

	// Logging out needs the CSRF token too, and ends the session on the server.
	if rec := b.post("/logout", url.Values{"csrf": {"0"}}); rec.Code != http.StatusForbidden {
		t.Errorf("logout without the token: %d", rec.Code)
	}
	old := b.cookies[sessionCookie]
	expectRedirect(t, b.post("/logout", nil), "/login")
	expectPage(t, b.get("/login"), 200, "You&#39;re logged out.")
	b.cookies[sessionCookie] = old
	expectRedirect(t, b.get("/admin/products"), "/login?next=%2Fadmin%2Fproducts")
}

func TestTheLoginFormNeedsItsOwnToken(t *testing.T) {
	_, b := newAdminFixture(t)
	// No login page first: no login cookie. Another site can't log the browser in.
	rec := b.post("/login", url.Values{"user": {"admin"}, "password": {adminPassword}, "csrf": {strings.Repeat("a", 64)}})
	expectPage(t, rec, http.StatusForbidden, "expired")
	b.get("/login")
	rec = b.post("/login", url.Values{"user": {"admin"}, "password": {adminPassword}, "csrf": {strings.Repeat("a", 64)}})
	expectPage(t, rec, http.StatusForbidden, "expired")
}

func TestTheBreakGlassAccountIsRateLimited(t *testing.T) {
	f, b := newAdminFixture(t)
	b.get("/login")
	for i := 0; i < loginAttempts; i++ {
		if rec := b.post("/login", url.Values{"user": {"admin"}, "password": {"wrong"}}); rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i+1, rec.Code)
		}
	}
	rec := b.post("/login", url.Values{"user": {"admin"}, "password": {adminPassword}})
	expectPage(t, rec, http.StatusTooManyRequests, "Too many attempts")
	// Another address isn't held up.
	other := newBrowser(t, f.s)
	other.get("/login")
	r := httptest.NewRequest("POST", "/login", strings.NewReader(url.Values{"user": {"admin"},
		"password": {adminPassword}, "csrf": {other.csrf}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.RemoteAddr = "192.0.2.99:1234"
	if rec := other.do(r); rec.Code != http.StatusSeeOther {
		t.Errorf("another address: %d", rec.Code)
	}
}

func TestOnlyAFewPasswordChecksRunAtOnce(t *testing.T) {
	f, _ := newAdminFixture(t)
	var mu sync.Mutex
	running, most := 0, 0
	release := make(chan struct{})
	f.s.passwords.wait = 200 * time.Millisecond
	f.s.passwords.match = func(string) bool {
		mu.Lock()
		running++
		most = max(most, running)
		mu.Unlock()
		<-release
		mu.Lock()
		running--
		mu.Unlock()
		return false
	}
	// Logins from as many addresses, so the rate limit per address doesn't stop any.
	const logins = passwordChecksAtOnce + 3
	codes := make(chan int, logins)
	for i := range logins {
		b := newBrowser(t, f.s)
		b.get("/login")
		r := httptest.NewRequest("POST", "/login", strings.NewReader(url.Values{"user": {"admin"},
			"password": {"wrong"}, "csrf": {b.csrf}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.RemoteAddr = fmt.Sprintf("192.0.2.%d:1234", 10+i)
		go func() { codes <- b.do(r).Code }()
	}
	// The ones that found no free slot give up after the wait; then the others finish.
	busy := 0
	for range logins - passwordChecksAtOnce {
		if code := <-codes; code == http.StatusTooManyRequests {
			busy++
		}
	}
	close(release)
	for range passwordChecksAtOnce {
		if code := <-codes; code != http.StatusUnauthorized {
			t.Errorf("a checked login: %d", code)
		}
	}
	if most > passwordChecksAtOnce || busy != logins-passwordChecksAtOnce {
		t.Errorf("%d checks ran at once (at most %d allowed), %d logins were turned away", most,
			passwordChecksAtOnce, busy)
	}
}

func TestNoBreakGlassAccount(t *testing.T) {
	f, b := newAdminFixture(t)
	f.s.cfg.AdminUser, f.s.cfg.AdminPassword = "", nil
	if strings.Contains(b.get("/login").Body.String(), "<form") {
		t.Error("the login page has a form without a break-glass account")
	}
	// The page has no form to take the token from; send the one the login cookie holds.
	expectPage(t, b.post("/login", url.Values{"user": {""}, "password": {""}, "csrf": {b.cookies[loginCookie]}}),
		http.StatusNotFound, "no break-glass account")
}

func TestLoginOnlySendsYouToAdminPages(t *testing.T) {
	for next, want := range map[string]string{
		"/admin/products/x": "/admin/products/x", "//evil.example/admin/": "/admin/products",
		"https://evil.example/admin/": "/admin/products", "/admin/\\evil": "/admin/products",
		"/healthz": "/admin/products", "": "/admin/products",
	} {
		if got := safeNext(next); got != want {
			t.Errorf("safeNext(%q) = %q, want %q", next, got, want)
		}
	}
}

func TestFormsNeedTheCSRFTokenAndThisSite(t *testing.T) {
	f, b := newAdminFixture(t)
	b.login()
	key := publicPEM(t, newKey(t))
	expectPage(t, b.post("/admin/products", url.Values{"name": {"heater"}, "public_key": {key}, "csrf": {""}}),
		http.StatusForbidden, "refused")
	expectPage(t, b.post("/admin/products", url.Values{"name": {"heater"}, "public_key": {key}, "csrf": {strings.Repeat("0", 64)}}),
		http.StatusForbidden)
	b.header.Set("Origin", "https://evil.example")
	expectPage(t, b.post("/admin/products", url.Values{"name": {"heater"}, "public_key": {key}}), http.StatusForbidden)
	b.header = http.Header{"Sec-Fetch-Site": {"cross-site"}}
	expectPage(t, b.post("/admin/products", url.Values{"name": {"heater"}, "public_key": {key}}), http.StatusForbidden)
	// A hidden origin is only believed with the browser's own word that the form is this site's.
	for _, h := range []http.Header{{"Origin": {"null"}}, {"Origin": {"null"}, "Sec-Fetch-Site": {"cross-site"}}} {
		b.header = h
		expectPage(t, b.post("/admin/products", url.Values{"name": {"heater"}, "public_key": {key}}), http.StatusForbidden)
	}
	if _, err := store.ProductByName(context.Background(), f.s.db, "heater"); err == nil {
		t.Fatal("a refused form created a product")
	}
	// The browser's own page: Origin is PUBLIC_URL.
	b.header = http.Header{"Origin": {"https://updates.example.com"}, "Sec-Fetch-Site": {"same-origin"}}
	expectRedirect(t, b.post("/admin/products", url.Values{"name": {"heater"}, "public_key": {key}}), "/admin/products/heater?tab=upload")
	// A browser that hides the origin sends "null", with Sec-Fetch-Site saying it's this site.
	b.header = http.Header{"Origin": {"null"}, "Sec-Fetch-Site": {"same-origin"}}
	expectRedirect(t, b.post("/admin/products", url.Values{"name": {"boiler"}, "public_key": {key}}), "/admin/products/boiler?tab=upload")

	// The upload form is multipart: its token is checked as well, before anything is published.
	r := newRelease("1.0.0", "image one")
	expectPage(t, b.upload("thermostat", "stable", r.signed(t, f.signer, "stable"), r.image, "nope"), http.StatusForbidden)
	if f.current("stable") != "" {
		t.Error("an upload without the token was published")
	}
	// The token must come first: an image before it is never written to disk.
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	w, _ := mw.CreateFormFile("image", "firmware.bin")
	w.Write(r.image)
	mw.WriteField("csrf", b.csrf)
	mw.Close()
	req := httptest.NewRequest("POST", "/admin/products/thermostat/releases", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	expectPage(t, b.do(req), http.StatusForbidden)
	if _, err := os.Stat(filepath.Join(f.s.cfg.DataDir, "images", ".incoming")); !os.IsNotExist(err) {
		t.Errorf("a refused upload's image reached the disk: %v", err)
	}
	f.noIncomingFiles()
}

// With Referrer-Policy: no-referrer, browsers send "Origin: null" with every form they post, which
// the origin check refuses: every admin form failed in a real browser.
func TestPagesLetBrowsersSendTheirOrigin(t *testing.T) {
	_, b := newAdminFixture(t)
	for _, path := range []string{"/login", "/healthz"} {
		if got := b.get(path).Header().Get("Referrer-Policy"); got != "same-origin" {
			t.Errorf("%s: Referrer-Policy %q, want same-origin", path, got)
		}
	}
}

func TestPagesAreNotCachedOrFramed(t *testing.T) {
	_, b := newAdminFixture(t)
	b.login()
	rec := b.get("/admin/products")
	h := rec.Header()
	if h.Get("Cache-Control") != "no-store" || h.Get("X-Frame-Options") != "DENY" ||
		!strings.Contains(h.Get("Content-Security-Policy"), "frame-ancestors 'none'") ||
		!strings.Contains(h.Get("Content-Security-Policy"), "form-action 'self'") {
		t.Errorf("headers %v", h)
	}
	css := b.get("/static/style.css")
	if css.Code != 200 || !strings.HasPrefix(css.Header().Get("Content-Type"), "text/css") {
		t.Errorf("style.css: %d %s", css.Code, css.Header().Get("Content-Type"))
	}
	if strings.Contains(rec.Body.String(), "<script") {
		t.Error("a page has a script")
	}
}

func TestSessionsEndAfterTwelveIdleHours(t *testing.T) {
	f, b := newAdminFixture(t)
	b.login()
	f.s.db.Exec(`UPDATE sessions SET last_seen_at = last_seen_at - ?`, int64(store.SessionIdle.Seconds())+60)
	expectRedirect(t, b.get("/admin/products"), "/login?next=%2Fadmin%2Fproducts")
}
