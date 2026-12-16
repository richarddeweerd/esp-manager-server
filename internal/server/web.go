package server

import (
	"bytes"
	"context"
	"crypto/subtle"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/richarddeweerd/esp-manager-server/internal/store"
)

// The admin interface is server-rendered pages with plain forms: no scripts, so the
// Content-Security-Policy allows none.

//go:embed web/templates/*.html
var templateFiles embed.FS

//go:embed web/static
var staticFiles embed.FS

// sessionCookie is the session's cookie. The __Host- prefix makes browsers insist on Secure,
// Path=/ and no Domain, so no other host can set it.
const sessionCookie = "__Host-espms_session"

const contentSecurityPolicy = "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; " +
	"frame-ancestors 'none'; base-uri 'none'"

var templateFuncs = template.FuncMap{
	"date":        func(t time.Time) string { return t.UTC().Format("2006-01-02") },
	"fingerprint": store.KeyFingerprint,
	"datetime":    func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") },
	"short": func(s string) string {
		if len(s) > 12 {
			return s[:12]
		}
		return s
	},
	"bytes": func(n int64) string {
		switch {
		case n >= 1<<20:
			return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
		case n >= 1<<10:
			return fmt.Sprintf("%.0f KiB", float64(n)/(1<<10))
		}
		return fmt.Sprintf("%d bytes", n)
	},
	"join":  strings.Join,
	"deref": func(t *time.Time) time.Time { return *t },
}

// pages are the templates, each parsed with the layout.
type pages map[string]*template.Template

func loadPages() pages {
	out := pages{}
	names, err := fs.Glob(templateFiles, "web/templates/*.html")
	if err != nil {
		panic(err)
	}
	for _, name := range names {
		base := strings.TrimSuffix(strings.TrimPrefix(name, "web/templates/"), ".html")
		if base == "layout" {
			continue
		}
		out[base] = template.Must(template.New(base).Funcs(templateFuncs).ParseFS(templateFiles,
			"web/templates/layout.html", name))
	}
	return out
}

// view is what every page gets.
type view struct {
	Title   string
	Session *store.Session
	Message string
	Error   string
	Data    any
}

func (s *Server) render(w http.ResponseWriter, status int, page string, v view) {
	var buf bytes.Buffer
	if err := s.pages[page].ExecuteTemplate(&buf, "layout", v); err != nil {
		s.log.Error("rendering a page", "page", page, "error", err.Error())
		http.Error(w, "the page failed to render", http.StatusInternalServerError)
		return
	}
	pageHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	w.Write(buf.Bytes())
}

func pageHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", contentSecurityPolicy)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Frame-Options", "DENY")
}

func (s *Server) renderError(w http.ResponseWriter, sess *store.Session, status int, message string) {
	s.render(w, status, "error", view{Title: http.StatusText(status), Session: sess, Data: message})
}

func (s *Server) webRoutes(mux *http.ServeMux) {
	s.pages = loadPages()
	// One exact path: a prefix pattern would clash with the device routes' /{product}/{file}.
	css, err := staticFiles.ReadFile("web/static/style.css")
	if err != nil {
		panic(err)
	}
	mux.HandleFunc("GET /static/style.css", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.Write(css)
	})
	s.loginRoutes(mux)
	s.adminRoutes(mux)
}

type sessionKey struct{}

// session returns the request's session, or nil.
func (s *Server) session(r *http.Request) *store.Session {
	if sess, ok := r.Context().Value(sessionKey{}).(*store.Session); ok {
		return sess
	}
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil
	}
	sess, err := store.SessionByID(r.Context(), s.db, c.Value)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.log.Error("reading a session", "error", err.Error())
		}
		return nil
	}
	return sess
}

func (s *Server) setSessionCookie(w http.ResponseWriter, id string) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: id, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteLaxMode})
}

func clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteLaxMode, MaxAge: -1})
}

// loggedIn runs next with the session in the context. Without one, a page asks for a login and
// anything else is refused.
func (s *Server) loggedIn(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess := s.session(r)
		if sess == nil {
			if r.Method == http.MethodGet {
				http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.Path), http.StatusSeeOther)
				return
			}
			s.renderError(w, nil, http.StatusForbidden, "Your session has ended. Log in again and repeat what you did.")
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), sessionKey{}, sess)))
	}
}

// sameOrigin refuses a request a browser marks as coming from another site, or whose Origin isn't
// PUBLIC_URL. It's on top of the CSRF token and SameSite cookies, not instead of them.
func (s *Server) sameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		return false
	}
	origin := r.Header.Get("Origin")
	// A browser that hides the origin (a strict referrer policy or privacy setting) sends "null";
	// its Sec-Fetch-Site, which pages can't set, still says where the form came from.
	if origin == "null" && r.Header.Get("Sec-Fetch-Site") == "same-origin" {
		return true
	}
	return origin == "" || origin == s.cfg.PublicURL.String()
}

func tokensMatch(a, b string) bool {
	return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// checkedForm is loggedIn for a form POST: the body is at most 64 KiB, and must carry the
// session's CSRF token and come from this site.
func (s *Server) checkedForm(next http.HandlerFunc) http.HandlerFunc {
	return s.loggedIn(func(w http.ResponseWriter, r *http.Request) {
		sess := s.session(r)
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		if !s.sameOrigin(r) || r.ParseForm() != nil || !tokensMatch(r.PostForm.Get("csrf"), sess.CSRF) {
			s.renderError(w, sess, http.StatusForbidden,
				"The form was refused: it didn't come from this site's own page. Reload the page and try again.")
			return
		}
		next(w, r)
	})
}

// flashCookie carries the message a form's redirect shows on the next page. A cookie rather than
// the URL, so nobody can link to a page with a message of their own.
const flashCookie = "__Host-espms_flash"

// redirect answers a form with the page to go to next, and a message for it.
func redirect(w http.ResponseWriter, r *http.Request, path, message string) {
	if message != "" {
		http.SetCookie(w, &http.Cookie{Name: flashCookie, Value: url.QueryEscape(message), Path: "/",
			Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: 60})
	}
	http.Redirect(w, r, path, http.StatusSeeOther)
}

// flash returns the message a redirect left, once.
func flash(w http.ResponseWriter, r *http.Request) string {
	c, err := r.Cookie(flashCookie)
	if err != nil {
		return ""
	}
	clearCookie(w, flashCookie)
	m, err := url.QueryUnescape(c.Value)
	if err != nil || len(m) > 500 {
		return ""
	}
	return m
}
