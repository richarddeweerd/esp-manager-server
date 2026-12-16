package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/richarddeweerd/esp-manager-server/internal/store"
)

// loginCookie holds the login form's CSRF token until the login, so another site can't log a
// browser in to an account of its choosing.
const loginCookie = "__Host-espms_login"

// The break-glass account allows this many attempts per address per minute.
const (
	loginAttempts = 5
	loginWindow   = time.Minute
)

// Checking the break-glass password takes 64 MiB (argon2id), so only this many checks run at once,
// over all addresses; an attempt waits at most passwordWait for its turn.
const (
	passwordChecksAtOnce = 2
	passwordWait         = 5 * time.Second
)

// passwordChecks limits how many break-glass password checks run at once.
type passwordChecks struct {
	slots chan struct{}
	wait  time.Duration
	// match checks a password; tests replace it.
	match func(string) bool
}

// check reports whether password is right, or busy when no check could start within the wait.
func (p *passwordChecks) check(r *http.Request, password string) (ok, busy bool) {
	timer := time.NewTimer(p.wait)
	defer timer.Stop()
	select {
	case p.slots <- struct{}{}:
	case <-timer.C:
		return false, true
	case <-r.Context().Done():
		return false, true
	}
	defer func() { <-p.slots }()
	return p.match(password), false
}

func randomToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Server) loginRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.localLogin)
	mux.HandleFunc("POST /logout", s.checkedForm(s.logout))
	mux.HandleFunc("GET /oidc/login", s.oidcLogin)
	mux.HandleFunc("GET /oidc/callback", s.oidcCallback)
}

// safeNext is where to go after logging in: an admin page, never another site.
func safeNext(next string) string {
	if strings.HasPrefix(next, "/admin/") && !strings.ContainsAny(next, "\\\r\n") {
		return next
	}
	return "/admin/products"
}

type loginData struct {
	OIDC, Local bool
	CSRF        string
	Next        string
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	if s.session(r) != nil {
		http.Redirect(w, r, safeNext(r.URL.Query().Get("next")), http.StatusSeeOther)
		return
	}
	s.showLogin(w, r, http.StatusOK, "")
}

func (s *Server) showLogin(w http.ResponseWriter, r *http.Request, status int, problem string) {
	token := randomToken()
	http.SetCookie(w, &http.Cookie{Name: loginCookie, Value: token, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteLaxMode, MaxAge: 3600})
	next := r.URL.Query().Get("next")
	if r.Method == http.MethodPost {
		next = r.PostForm.Get("next")
	}
	if problem == "" {
		problem = flash(w, r)
	}
	s.render(w, status, "login", view{Title: "Log in", Error: problem, Data: loginData{
		OIDC: s.cfg.OIDC != nil, Local: s.cfg.AdminPassword != nil, CSRF: token, Next: safeNext(next)}})
}

func (s *Server) localLogin(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	c, err := r.Cookie(loginCookie)
	if !s.sameOrigin(r) || r.ParseForm() != nil || err != nil || !tokensMatch(r.PostForm.Get("csrf"), c.Value) {
		s.showLogin(w, r, http.StatusForbidden, "The login form had expired. Try again.")
		return
	}
	if s.cfg.AdminPassword == nil {
		s.showLogin(w, r, http.StatusNotFound, "This server has no break-glass account.")
		return
	}
	client := ClientIP(r, s.cfg.TrustedProxies)
	if !s.loginLimit.allow(client, time.Now()) {
		s.log.Warn("login refused: too many attempts", "client", client.String())
		s.showLogin(w, r, http.StatusTooManyRequests, "Too many attempts. Wait a minute and try again.")
		return
	}
	user := r.PostForm.Get("user")
	// The password is always checked, so a wrong user name takes as long as a wrong password.
	passwordOK, busy := s.passwords.check(r, r.PostForm.Get("password"))
	if busy {
		s.log.Warn("login refused: too many password checks at once", "client", client.String())
		s.showLogin(w, r, http.StatusTooManyRequests, "Too many attempts. Wait a minute and try again.")
		return
	}
	userOK := subtle.ConstantTimeCompare([]byte(user), []byte(s.cfg.AdminUser)) == 1
	if !passwordOK || !userOK {
		s.log.Warn("login failed", "method", "local", "client", client.String())
		s.showLogin(w, r, http.StatusUnauthorized, "Wrong user or password.")
		return
	}
	u, err := store.LoginUser(r.Context(), s.db, store.UserLocal, "", s.cfg.AdminUser, "", "")
	if err != nil {
		s.pageError(w, r, nil, err)
		return
	}
	s.startSession(w, r, u, "local", r.PostForm.Get("next"))
}

// startSession logs u in with a new session ID, so no ID from before the login stays valid.
func (s *Server) startSession(w http.ResponseWriter, r *http.Request, u *store.User, method, next string) {
	id, _, err := store.CreateSession(r.Context(), s.db, u)
	if err != nil {
		s.pageError(w, r, nil, err)
		return
	}
	if err := store.RecordLogin(r.Context(), s.db, u.Actor(), method); err != nil {
		s.pageError(w, r, nil, err)
		return
	}
	s.log.Info("logged in", "method", method, "user", u.Actor(), "client", ClientIP(r, s.cfg.TrustedProxies).String())
	clearCookie(w, loginCookie)
	s.setSessionCookie(w, id)
	http.Redirect(w, r, safeNext(next), http.StatusSeeOther)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		if err := store.DeleteSession(r.Context(), s.db, c.Value); err != nil {
			s.pageError(w, r, nil, err)
			return
		}
	}
	clearCookie(w, sessionCookie)
	redirect(w, r, "/login", "You're logged out.")
}

func (s *Server) pageError(w http.ResponseWriter, r *http.Request, sess *store.Session, err error) {
	s.log.ErrorContext(r.Context(), "request failed", "path", r.URL.Path, "error", err.Error())
	s.renderError(w, sess, http.StatusInternalServerError, "Something went wrong on the server; its log says what.")
}

// formFailed answers a form whose change the store refused: input it can't use (400) or a change
// the data doesn't allow (409) goes back to the form's page through refuse, with the store's
// words; something that doesn't exist (404) gets an error page; anything else is the server's.
func (s *Server) formFailed(w http.ResponseWriter, r *http.Request, err error, refuse func(status int, problem string)) {
	var bad *store.BadInput
	var refused *store.Refused
	switch {
	case errors.As(err, &bad):
		refuse(http.StatusBadRequest, bad.Error())
	case errors.As(err, &refused):
		refuse(http.StatusConflict, refused.Error())
	case errors.Is(err, store.ErrNotFound):
		s.renderError(w, s.session(r), http.StatusNotFound, "It no longer exists.")
	default:
		s.pageError(w, r, s.session(r), err)
	}
}

// rateLimit allows a number of events per address in a sliding window.
type rateLimit struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	hits   map[netip.Addr][]time.Time
}

func newRateLimit(max int, window time.Duration) *rateLimit {
	return &rateLimit{max: max, window: window, hits: map[netip.Addr][]time.Time{}}
}

func (l *rateLimit) allow(a netip.Addr, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.hits) > 10000 {
		for addr, times := range l.hits {
			if now.Sub(times[len(times)-1]) > l.window {
				delete(l.hits, addr)
			}
		}
	}
	recent := l.hits[a][:0]
	for _, t := range l.hits[a] {
		if now.Sub(t) < l.window {
			recent = append(recent, t)
		}
	}
	if len(recent) >= l.max {
		l.hits[a] = recent
		return false
	}
	l.hits[a] = append(recent, now)
	return true
}
