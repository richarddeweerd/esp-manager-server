package server

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/richarddeweerd/esp-manager-server/internal/config"
)

// fakeProvider is an OIDC provider like Authelia: discovery, keys, a token endpoint that checks
// the client and PKCE, and userinfo.
type fakeProvider struct {
	t   *testing.T
	srv *httptest.Server
	key *rsa.PrivateKey

	mu    sync.Mutex
	codes map[string]fakeGrant // code → what the authorisation request said

	// What the next login is: the claims in the ID token and those userinfo adds.
	idClaims, userinfo map[string]any
	// wrongNonce makes the ID token carry another nonce.
	wrongNonce    bool
	userinfoCalls int
}

type fakeGrant struct{ nonce, challenge string }

func newFakeProvider(t *testing.T) *fakeProvider {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &fakeProvider{t: t, key: key, codes: map[string]fakeGrant{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"issuer": p.srv.URL, "authorization_endpoint": p.srv.URL + "/authorize",
			"token_endpoint": p.srv.URL + "/token", "jwks_uri": p.srv.URL + "/jwks",
			"userinfo_endpoint": p.srv.URL + "/userinfo", "id_token_signing_alg_values_supported": []string{"RS256"},
			"code_challenge_methods_supported": []string{"S256"},
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &p.key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("POST /token", p.token)
	mux.HandleFunc("GET /userinfo", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.userinfoCalls++
		if r.Header.Get("Authorization") != "Bearer access-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		out := map[string]any{"sub": p.idClaims["sub"]}
		for k, v := range p.userinfo {
			out[k] = v
		}
		json.NewEncoder(w).Encode(out)
	})
	p.srv = httptest.NewServer(mux)
	t.Cleanup(p.srv.Close)
	return p
}

func (p *fakeProvider) token(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	user, secret, _ := r.BasicAuth()
	if user == "" {
		user, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	p.mu.Lock()
	grant, ok := p.codes[r.PostForm.Get("code")]
	delete(p.codes, r.PostForm.Get("code"))
	p.mu.Unlock()
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if user != "esp-manager-server" || secret != "client-secret" || !ok ||
		base64.RawURLEncoding.EncodeToString(sum[:]) != grant.challenge ||
		r.PostForm.Get("redirect_uri") != "https://updates.example.com/oidc/callback" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte(`{"error":"invalid_grant"}`))
		return
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: p.key},
		(&jose.SignerOptions{}).WithHeader("kid", "k1"))
	if err != nil {
		p.t.Fatal(err)
	}
	nonce := grant.nonce
	if p.wrongNonce {
		nonce = "another"
	}
	claims := map[string]any{"iss": p.srv.URL, "aud": "esp-manager-server", "exp": time.Now().Add(time.Hour).Unix(),
		"iat": time.Now().Unix(), "nonce": nonce}
	for k, v := range p.idClaims {
		claims[k] = v
	}
	idToken, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		p.t.Fatal(err)
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"access_token": "access-token", "token_type": "Bearer",
		"expires_in": 300, "id_token": idToken})
}

// authorize does what the provider's login page would: it notes the request, and returns the
// callback the browser is sent to.
func (p *fakeProvider) authorize(t *testing.T, location string) string {
	t.Helper()
	u, err := url.Parse(location)
	if err != nil || !strings.HasPrefix(location, p.srv.URL+"/authorize?") {
		t.Fatalf("redirected to %q", location)
	}
	q := u.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("nonce") == "" ||
		q.Get("client_id") != "esp-manager-server" || q.Get("response_type") != "code" ||
		!strings.Contains(q.Get("scope"), "openid") || !strings.Contains(q.Get("scope"), "groups") {
		t.Fatalf("authorisation request %v", q)
	}
	code := "code-" + q.Get("state")[:8]
	p.mu.Lock()
	p.codes[code] = fakeGrant{nonce: q.Get("nonce"), challenge: q.Get("code_challenge")}
	p.mu.Unlock()
	return "/oidc/callback?" + url.Values{"code": {code}, "state": {q.Get("state")}}.Encode()
}

func newOIDCFixture(t *testing.T) (*uploadFixture, *browser, *fakeProvider) {
	f, b := newAdminFixture(t)
	p := newFakeProvider(t)
	f.s.cfg.OIDC = &config.OIDC{Issuer: p.srv.URL, ClientID: "esp-manager-server", ClientSecret: "client-secret",
		AdminGroup: "firmware-admins", GroupsClaim: "groups"}
	p.idClaims = map[string]any{"sub": "u-123", "name": "Ann Example", "email": "ann@example.com",
		"groups": []string{"staff", "firmware-admins"}}
	return f, b, p
}

// ssoLogin goes through the login like a browser, and returns the callback's answer.
func ssoLogin(t *testing.T, b *browser, p *fakeProvider, next string) *httptest.ResponseRecorder {
	t.Helper()
	rec := b.get("/oidc/login?next=" + url.QueryEscape(next))
	if rec.Code != http.StatusFound {
		t.Fatalf("/oidc/login: %d %s", rec.Code, rec.Body)
	}
	return b.get(p.authorize(t, rec.Header().Get("Location")))
}

func TestOIDCLogin(t *testing.T) {
	f, b, p := newOIDCFixture(t)
	expectPage(t, b.get("/login"), 200, "Log in with single sign-on", "when single sign-on is down")
	expectRedirect(t, ssoLogin(t, b, p, "/admin/products/thermostat"), "/admin/products/thermostat")
	expectPage(t, b.get("/admin/products/thermostat"), 200, "Ann Example")
	if p.userinfoCalls != 0 {
		t.Error("userinfo was asked although the ID token had the groups")
	}
	var kind, issuer, subject, email string
	f.s.db.QueryRow(`SELECT kind, issuer, subject, email FROM users`).Scan(&kind, &issuer, &subject, &email)
	if kind != "oidc" || issuer != p.srv.URL || subject != "u-123" || email != "ann@example.com" {
		t.Errorf("user %s %s %s %s", kind, issuer, subject, email)
	}
	if auditCount(t, f.s, "login", "Ann Example <ann@example.com>") != 1 {
		t.Error("the login isn't in the audit log")
	}
	// What they do is in the audit log under their name.
	b.get("/admin/products/thermostat")
	b.post("/admin/products/thermostat/keys", url.Values{"name": {"ci"}})
	if auditCount(t, f.s, "create-key", "Ann Example <ann@example.com>") != 1 {
		t.Error("the user's action isn't in the audit log under their name")
	}
}

func TestOIDCGroupsFromUserinfo(t *testing.T) {
	_, b, p := newOIDCFixture(t)
	// Authelia's default: the ID token has little more than the subject.
	p.idClaims = map[string]any{"sub": "u-123"}
	p.userinfo = map[string]any{"groups": []string{"firmware-admins"}, "preferred_username": "ann"}
	expectRedirect(t, ssoLogin(t, b, p, ""), "/admin/products")
	expectPage(t, b.get("/admin/products"), 200, ">ann<")
	if p.userinfoCalls != 1 {
		t.Errorf("userinfo asked %d times", p.userinfoCalls)
	}
}

func TestOIDCUserinfoMustBeAboutTheSameSubject(t *testing.T) {
	_, b, p := newOIDCFixture(t)
	p.idClaims = map[string]any{"sub": "u-123"}
	p.userinfo = map[string]any{"sub": "someone-else", "groups": []string{"firmware-admins"}}
	expectPage(t, ssoLogin(t, b, p, ""), http.StatusForbidden, "didn&#39;t work")
	if _, ok := b.cookies[sessionCookie]; ok {
		t.Error("userinfo about another subject let them in")
	}
}

func TestOIDCCallbackMustMatchThisBrowsersLogin(t *testing.T) {
	_, b, p := newOIDCFixture(t)
	// Someone else starts a login and gets as far as the callback...
	attacker := newBrowser(t, b.s)
	callback := p.authorize(t, attacker.get("/oidc/login").Header().Get("Location"))
	// ...and has this browser, in the middle of its own login, open it.
	b.get("/oidc/login")
	expectPage(t, b.get(callback), http.StatusBadRequest, "another browser")
	if _, ok := b.cookies[sessionCookie]; ok {
		t.Error("this browser was logged in with someone else's login")
	}
}

func TestOIDCRefusesSomeoneOutsideTheGroup(t *testing.T) {
	f, b, p := newOIDCFixture(t)
	p.idClaims["groups"] = []string{"staff"}
	expectPage(t, ssoLogin(t, b, p, ""), http.StatusForbidden, "not in the group", "firmware-admins")
	if _, ok := b.cookies[sessionCookie]; ok {
		t.Error("someone outside the group got a session")
	}
	// A single group as a string counts too.
	p.idClaims["groups"] = "firmware-admins"
	expectRedirect(t, ssoLogin(t, b, p, ""), "/admin/products")
	if !strings.Contains(f.logs.String(), "isn't in firmware-admins") {
		t.Error("the refusal isn't logged")
	}
}

func TestOIDCChecksStateNonceAndPKCE(t *testing.T) {
	_, b, p := newOIDCFixture(t)

	// The callback in another browser: no cookie.
	rec := b.get("/oidc/login")
	callback := p.authorize(t, rec.Header().Get("Location"))
	other := newBrowser(t, b.s)
	expectPage(t, other.get(callback), http.StatusBadRequest, "another browser")
	// The state is used up even so; the first browser can't use it any more either.
	expectPage(t, b.get(callback), http.StatusBadRequest)

	// A forged state.
	b.get("/oidc/login")
	expectPage(t, b.get("/oidc/callback?code=x&state="+strings.Repeat("a", 64)), http.StatusBadRequest)

	// A wrong nonce in the ID token.
	p.wrongNonce = true
	expectPage(t, ssoLogin(t, b, p, ""), http.StatusForbidden, "didn&#39;t work")
	p.wrongNonce = false

	// The code with another verifier: the provider refuses the exchange.
	rec = b.get("/oidc/login")
	loc, _ := url.Parse(rec.Header().Get("Location"))
	q := loc.Query()
	q.Set("code_challenge", "AAAA")
	callback = p.authorize(t, p.srv.URL+"/authorize?"+q.Encode())
	expectPage(t, b.get(callback), http.StatusForbidden, "didn&#39;t work")

	// The provider refusing the login.
	rec = b.get("/oidc/login")
	loc, _ = url.Parse(rec.Header().Get("Location"))
	expectPage(t, b.get("/oidc/callback?error=access_denied&state="+loc.Query().Get("state")), http.StatusForbidden, "access_denied")
	if _, ok := b.cookies[sessionCookie]; ok {
		t.Error("a failed login left a session")
	}
}

func TestOIDCLoginsExpire(t *testing.T) {
	_, b, p := newOIDCFixture(t)
	callback := p.authorize(t, b.get("/oidc/login").Header().Get("Location"))
	b.s.oidc.mu.Lock()
	for state, l := range b.s.oidc.pending {
		l.expires = time.Now().Add(-time.Second)
		b.s.oidc.pending[state] = l
	}
	b.s.oidc.mu.Unlock()
	expectPage(t, b.get(callback), http.StatusBadRequest, "took too long")
}

func TestTheBreakGlassAccountWorksWhileTheProviderIsDown(t *testing.T) {
	_, b, p := newOIDCFixture(t)
	p.srv.Close()
	expectPage(t, b.get("/oidc/login"), http.StatusBadGateway, "isn&#39;t reachable", "break-glass account")
	b.login()
	expectPage(t, b.get("/admin/products"), 200, "thermostat")
}

func TestNoOIDC(t *testing.T) {
	_, b := newAdminFixture(t)
	expectPage(t, b.get("/oidc/login"), http.StatusNotFound, "no single sign-on")
	expectPage(t, b.get("/oidc/callback?code=x&state=y"), http.StatusNotFound)
}
