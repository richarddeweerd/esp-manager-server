// Package server is the HTTP side of the Update Server.
package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/richarddeweerd/esp-manager-server/internal/config"
	"github.com/richarddeweerd/esp-manager-server/internal/images"
	"github.com/richarddeweerd/esp-manager-server/internal/store"
)

// How often fetch counts are written, and how often old counts and audit entries are removed.
const (
	flushEvery = time.Minute
	purgeEvery = 24 * time.Hour
)

// Server serves devices, the admin interface and the upload API.
type Server struct {
	cfg     *config.Config
	db      *sql.DB
	log     *slog.Logger
	handler http.Handler

	// The admin interface's pages, the break-glass account's rate limit and OIDC logins.
	pages      pages
	loginLimit *rateLimit
	passwords  passwordChecks
	oidc       oidcState

	// Manifest fetches and image downloads, written to the database every flushEvery.
	counts *store.Counter

	// images keeps the image files; it's locked while a release is published or deleted, from the
	// database change until the file is in place or removed, so the two never disagree.
	images *images.Library
	// beforeImageRemoval, when set, runs while a deleted release's image is about to be removed.
	// Tests set it.
	beforeImageRemoval func()

	// uploadTimeout is how long an upload's body may take; tests shorten it.
	uploadTimeout time.Duration

	// Where TLS_MODE=acme listens: HTTPS, and plain HTTP for HTTP-01 challenges and redirects.
	// Tests change them.
	httpsAddr, challengeAddr string
}

// New returns a server for cfg, storing its data in db.
func New(cfg *config.Config, db *sql.DB, log *slog.Logger) *Server {
	s := &Server{cfg: cfg, db: db, log: log, httpsAddr: ":443", challengeAddr: ":80",
		loginLimit: newRateLimit(loginAttempts, loginWindow), counts: store.NewCounter(),
		uploadTimeout: uploadTimeout, images: images.New(cfg.DataDir)}
	s.oidc.pending = map[string]oidcLogin{}
	s.passwords = passwordChecks{slots: make(chan struct{}, passwordChecksAtOnce), wait: passwordWait,
		match: func(password string) bool { return s.cfg.AdminPassword.Matches(password) }}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.healthz)
	s.deviceRoutes(mux)
	s.uploadRoutes(mux)
	s.webRoutes(mux)
	s.handler = s.logRequests(headers(mux))
	return s
}

// Handler returns the server's routes, for tests.
func (s *Server) Handler() http.Handler { return s.handler }

// Run serves until ctx is done, then lets requests in flight finish for up to 10 seconds. When
// ready isn't nil, it gets the address of the main listener: HTTP_ADDR in proxy mode, HTTPS in
// acme mode.
func (s *Server) Run(ctx context.Context, ready func(net.Addr)) error {
	if s.cfg.TLSMode == config.TLSACME {
		return s.runACME(ctx, ready)
	}
	ln, err := net.Listen("tcp", s.cfg.HTTPAddr)
	if err != nil {
		return err
	}
	if ready != nil {
		ready(ln.Addr())
	}
	return s.serve(ctx, listening{s.newHTTPServer(s.handler), ln})
}

// Serve serves the routes over plain HTTP on ln until ctx is done.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	return s.serve(ctx, listening{s.newHTTPServer(s.handler), ln})
}

func (s *Server) newHTTPServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}
}

type listening struct {
	srv *http.Server
	ln  net.Listener
}

// serve runs every server until ctx is done or one of them fails, then shuts them all down.
func (s *Server) serve(ctx context.Context, servers ...listening) error {
	housekeeping, stopHousekeeping := context.WithCancel(context.Background())
	housekeepingDone := make(chan struct{})
	go func() {
		defer close(housekeepingDone)
		s.housekeeping(housekeeping)
	}()
	errc := make(chan error, len(servers))
	for _, l := range servers {
		tls := l.srv.TLSConfig != nil
		s.log.Info("listening", "address", l.ln.Addr().String(), "tls_mode", string(s.cfg.TLSMode), "tls", tls)
		go func() {
			if tls {
				errc <- l.srv.ServeTLS(l.ln, "", "")
			} else {
				errc <- l.srv.Serve(l.ln)
			}
		}()
	}
	var err error
	select {
	case err = <-errc:
	case <-ctx.Done():
	}
	s.log.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, l := range servers {
		if e := l.srv.Shutdown(shutdownCtx); e != nil && err == nil {
			err = fmt.Errorf("shutting down: %w", e)
		}
	}
	// Requests have finished: the last counts go in now.
	stopHousekeeping()
	<-housekeepingDone
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return err
}

// housekeeping writes the fetch counts every flushEvery, and at start-up and every purgeEvery
// removes counts and audit entries past their retention and files nothing refers to. When ctx is done it writes the counts
// one last time.
func (s *Server) housekeeping(ctx context.Context) {
	flush := time.NewTicker(flushEvery)
	defer flush.Stop()
	purge := time.NewTicker(purgeEvery)
	defer purge.Stop()
	s.purge()
	for {
		select {
		case <-flush.C:
			s.flushCounts()
		case <-purge.C:
			s.purge()
		case <-ctx.Done():
			s.flushCounts()
			return
		}
	}
}

func (s *Server) flushCounts() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.counts.Flush(ctx, s.db); err != nil {
		s.log.Error("writing fetch counts", "error", err.Error())
	}
}

func (s *Server) purge() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := store.Purge(ctx, s.db, time.Now()); err != nil {
		s.log.Error("removing old counts and audit entries", "error", err.Error())
	}
	s.sweep(ctx, time.Now())
}

func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := s.db.PingContext(ctx); err != nil {
		s.log.Error("health check: database unavailable", "error", err)
		w.WriteHeader(http.StatusServiceUnavailable)
		fmt.Fprintln(w, "database unavailable")
		return
	}
	fmt.Fprintln(w, "ok")
}

// headers sets the headers every answer gets.
func headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		// Not no-referrer: with it, browsers send "Origin: null" with every form they post, and
		// the admin interface's origin check refuses them all. same-origin still tells other sites
		// nothing.
		h.Set("Referrer-Policy", "same-origin")
		// PUBLIC_URL is always https://, so browsers may as well never try plain HTTP.
		h.Set("Strict-Transport-Security", "max-age=31536000")
		next.ServeHTTP(w, r)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (r *statusRecorder) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
	r.ResponseWriter.WriteHeader(status)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	n, err := r.ResponseWriter.Write(b)
	r.bytes += int64(n)
	return n, err
}

func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// logRequests logs one line per request. The query string is left out, since it may carry
// secrets; health checks are logged at debug level, since a container runtime asks every few
// seconds.
func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		if rec.status == 0 {
			rec.status = http.StatusOK
		}
		level := slog.LevelInfo
		if r.URL.Path == "/healthz" {
			level = slog.LevelDebug
		}
		s.log.LogAttrs(r.Context(), level, "request",
			slog.String("method", r.Method),
			slog.String("path", r.URL.Path),
			slog.Int("status", rec.status),
			slog.Int64("bytes", rec.bytes),
			slog.Int64("duration_ms", time.Since(start).Milliseconds()),
			slog.String("client", ClientIP(r, s.cfg.TrustedProxies).String()),
		)
	})
}

// ClientIP returns the address a request came from. X-Forwarded-For is only believed when the
// connection comes from a trusted proxy; then the client is the last address in it that isn't a
// trusted proxy itself.
func ClientIP(r *http.Request, trusted []netip.Prefix) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	addr = addr.Unmap()
	if !isTrusted(addr, trusted) {
		return addr
	}
	var hops []string
	for _, v := range r.Header.Values("X-Forwarded-For") {
		hops = append(hops, strings.Split(v, ",")...)
	}
	for i := len(hops) - 1; i >= 0; i-- {
		hop, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		hop = hop.Unmap()
		addr = hop
		if !isTrusted(hop, trusted) {
			break
		}
	}
	return addr
}

func isTrusted(a netip.Addr, trusted []netip.Prefix) bool {
	for _, p := range trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
