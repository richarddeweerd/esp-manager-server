package server

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/richarddeweerd/esp-manager-server/internal/store"
)

// Logging in through OIDC (Authelia): the authorisation code flow with PKCE. The provider is
// looked up on the first login, not at start-up, so the server starts, and the break-glass account
// works, while the provider is down.

// oidcCookie ties the callback to the browser that started the login.
const oidcCookie = "__Host-espms_oidc"

// A login has this long to come back from the provider.
const oidcPendingFor = 10 * time.Minute

type oidcLogin struct {
	nonce, verifier, next string
	expires               time.Time
}

type oidcState struct {
	mu       sync.Mutex
	provider *oidc.Provider
	pending  map[string]oidcLogin
}

func (s *Server) oidcProvider(ctx context.Context) (*oidc.Provider, error) {
	s.oidc.mu.Lock()
	defer s.oidc.mu.Unlock()
	if s.oidc.provider != nil {
		return s.oidc.provider, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	p, err := oidc.NewProvider(ctx, s.cfg.OIDC.Issuer)
	if err != nil {
		return nil, err
	}
	s.oidc.provider = p
	return p, nil
}

func (s *Server) oauth2Config(p *oidc.Provider) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     s.cfg.OIDC.ClientID,
		ClientSecret: s.cfg.OIDC.ClientSecret,
		Endpoint:     p.Endpoint(),
		RedirectURL:  s.cfg.PublicURL.String() + "/oidc/callback",
		Scopes:       []string{oidc.ScopeOpenID, "profile", "email", "groups"},
	}
}

func (s *Server) oidcLogin(w http.ResponseWriter, r *http.Request) {
	if s.cfg.OIDC == nil {
		s.showLogin(w, r, http.StatusNotFound, "This server has no single sign-on.")
		return
	}
	p, err := s.oidcProvider(r.Context())
	if err != nil {
		s.log.Error("OIDC provider unavailable", "issuer", s.cfg.OIDC.Issuer, "error", err.Error())
		s.showLogin(w, r, http.StatusBadGateway, "Single sign-on isn't reachable right now. Use the break-glass account if this is urgent.")
		return
	}
	state, nonce, verifier := randomToken(), randomToken(), oauth2.GenerateVerifier()
	now := time.Now()
	s.oidc.mu.Lock()
	for k, v := range s.oidc.pending {
		if now.After(v.expires) {
			delete(s.oidc.pending, k)
		}
	}
	if len(s.oidc.pending) >= 1000 {
		s.oidc.mu.Unlock()
		s.showLogin(w, r, http.StatusServiceUnavailable, "Too many logins at once. Try again in a few minutes.")
		return
	}
	s.oidc.pending[state] = oidcLogin{nonce: nonce, verifier: verifier, next: safeNext(r.URL.Query().Get("next")),
		expires: now.Add(oidcPendingFor)}
	s.oidc.mu.Unlock()

	// Lax, since the provider sends the browser back with a top-level GET.
	http.SetCookie(w, &http.Cookie{Name: oidcCookie, Value: state, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteLaxMode, MaxAge: int(oidcPendingFor.Seconds())})
	http.Redirect(w, r, s.oauth2Config(p).AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)),
		http.StatusFound)
}

func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	if s.cfg.OIDC == nil {
		s.showLogin(w, r, http.StatusNotFound, "This server has no single sign-on.")
		return
	}
	q := r.URL.Query()
	state := q.Get("state")
	c, err := r.Cookie(oidcCookie)
	clearCookie(w, oidcCookie)
	s.oidc.mu.Lock()
	login, ok := s.oidc.pending[state]
	delete(s.oidc.pending, state)
	s.oidc.mu.Unlock()
	if err != nil || state == "" || !tokensMatch(state, c.Value) || !ok || time.Now().After(login.expires) {
		s.showLogin(w, r, http.StatusBadRequest, "The login took too long or was started in another browser. Try again.")
		return
	}
	if e := q.Get("error"); e != "" {
		s.log.Warn("OIDC login refused by the provider", "error", e, "description", q.Get("error_description"))
		s.showLogin(w, r, http.StatusForbidden, "Single sign-on refused the login ("+e+").")
		return
	}
	u, failure := s.oidcUser(r.Context(), q.Get("code"), login)
	if failure != nil {
		s.log.Warn("OIDC login failed", "error", failure.Error(), "client", ClientIP(r, s.cfg.TrustedProxies).String())
		s.showLogin(w, r, http.StatusForbidden, failure.userMessage)
		return
	}
	s.startSession(w, r, u, "oidc", login.next)
}

// oidcError is a failed OIDC login: what the log says, and what the person is told.
type oidcError struct {
	err         error
	userMessage string
}

func (e *oidcError) Error() string { return e.err.Error() }

func oidcFailed(user string, format string, args ...any) *oidcError {
	return &oidcError{err: fmt.Errorf(format, args...), userMessage: user}
}

func (s *Server) oidcUser(ctx context.Context, code string, login oidcLogin) (*store.User, *oidcError) {
	const failed = "Single sign-on didn't work. Try again; if it keeps failing, the server's log says why."
	p, err := s.oidcProvider(ctx)
	if err != nil {
		return nil, oidcFailed(failed, "provider: %v", err)
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	token, err := s.oauth2Config(p).Exchange(ctx, code, oauth2.VerifierOption(login.verifier))
	if err != nil {
		return nil, oidcFailed(failed, "exchanging the code: %v", err)
	}
	raw, _ := token.Extra("id_token").(string)
	if raw == "" {
		return nil, oidcFailed(failed, "the token response has no id_token")
	}
	idToken, err := p.Verifier(&oidc.Config{ClientID: s.cfg.OIDC.ClientID}).Verify(ctx, raw)
	if err != nil {
		return nil, oidcFailed(failed, "verifying the ID token: %v", err)
	}
	if !tokensMatch(idToken.Nonce, login.nonce) {
		return nil, oidcFailed(failed, "the ID token's nonce doesn't match the login's")
	}
	claims := map[string]any{}
	if err := idToken.Claims(&claims); err != nil {
		return nil, oidcFailed(failed, "reading the ID token's claims: %v", err)
	}
	// Authelia, among others, may leave groups, name and email out of the ID token and give them
	// from the userinfo endpoint instead.
	if _, ok := claims[s.cfg.OIDC.GroupsClaim]; !ok {
		info, err := p.UserInfo(ctx, oauth2.StaticTokenSource(token))
		if err != nil {
			return nil, oidcFailed(failed, "the ID token has no %s claim, and userinfo failed: %v", s.cfg.OIDC.GroupsClaim, err)
		}
		if info.Subject != idToken.Subject {
			return nil, oidcFailed(failed, "userinfo is about subject %q, the ID token about %q", info.Subject, idToken.Subject)
		}
		more := map[string]any{}
		if err := info.Claims(&more); err != nil {
			return nil, oidcFailed(failed, "reading userinfo: %v", err)
		}
		for k, v := range more {
			if _, ok := claims[k]; !ok {
				claims[k] = v
			}
		}
	}
	name, _ := claims["name"].(string)
	if name == "" {
		name, _ = claims["preferred_username"].(string)
	}
	email, _ := claims["email"].(string)
	if !slices.Contains(stringList(claims[s.cfg.OIDC.GroupsClaim]), s.cfg.OIDC.AdminGroup) {
		return nil, oidcFailed("You're not in the group that may use this server ("+s.cfg.OIDC.AdminGroup+").",
			"subject %q (%s) isn't in %s", idToken.Subject, email, s.cfg.OIDC.AdminGroup)
	}
	u, err := store.LoginUser(ctx, s.db, store.UserOIDC, idToken.Issuer, idToken.Subject, name, email)
	if err != nil {
		return nil, oidcFailed(failed, "recording the user: %v", err)
	}
	return u, nil
}

// stringList reads a claim that's a list of strings, or a single string.
func stringList(v any) []string {
	switch v := v.(type) {
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, x := range v {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}
