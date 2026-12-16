package server

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/richarddeweerd/esp-manager-server/internal/config"
	"github.com/richarddeweerd/esp-manager-server/internal/images"
	"github.com/richarddeweerd/esp-manager-server/internal/store"
)

func newServer(t *testing.T) (*Server, *bytes.Buffer) {
	t.Helper()
	db, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "server.db"), "wal")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	var logs bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	cfg := &config.Config{PublicURL: &url.URL{Scheme: "https", Host: "updates.example.com"},
		TLSMode: config.TLSProxy, HTTPAddr: ":0", MaxImageSize: config.DefaultMaxImageSize, DataDir: t.TempDir(),
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}
	return New(cfg, db, log), &logs
}

// imagePath is where the server keeps a product's image.
func (s *Server) imagePath(product, sha string) string {
	return filepath.Join(s.cfg.DataDir, filepath.FromSlash(images.Name(product, sha)))
}

func get(s *Server, method, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(method, path, nil))
	return rec
}

func TestHealthz(t *testing.T) {
	s, logs := newServer(t)
	rec := get(s, "GET", "/healthz")
	if rec.Code != 200 || rec.Body.String() != "ok\n" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("GET /healthz: %d %q %v", rec.Code, rec.Body.String(), rec.Header())
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Error("nosniff is missing")
	}
	if !strings.Contains(logs.String(), `"level":"DEBUG","msg":"request","method":"GET","path":"/healthz","status":200`) {
		t.Errorf("unexpected log %s", logs.String())
	}
	if rec := get(s, "HEAD", "/healthz"); rec.Code != 200 {
		t.Errorf("HEAD /healthz: %d", rec.Code)
	}
}

func TestHealthzFailsWithoutTheDatabase(t *testing.T) {
	s, _ := newServer(t)
	s.db.Close()
	if rec := get(s, "GET", "/healthz"); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("GET /healthz with a closed database: %d", rec.Code)
	}
}

func TestUnknownPathsAndMethods(t *testing.T) {
	s, _ := newServer(t)
	if rec := get(s, "GET", "/nope"); rec.Code != 404 {
		t.Errorf("GET /nope: %d", rec.Code)
	}
	if rec := get(s, "POST", "/healthz"); rec.Code != 405 {
		t.Errorf("POST /healthz: %d", rec.Code)
	}
}

func TestRequestLogLeavesOutTheQuery(t *testing.T) {
	s, logs := newServer(t)
	get(s, "GET", "/thermostat/stable.json?token=secret")
	if strings.Contains(logs.String(), "secret") || !strings.Contains(logs.String(), `"path":"/thermostat/stable.json"`) {
		t.Errorf("unexpected log %s", logs.String())
	}
}

func TestClientIP(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fd00::/8")}
	for _, tc := range []struct {
		remote, xff, want string
	}{
		{"203.0.113.5:1234", "", "203.0.113.5"},
		{"203.0.113.5:1234", "198.51.100.1", "203.0.113.5"}, // untrusted peer: header ignored
		{"10.0.0.2:1234", "198.51.100.1", "198.51.100.1"},
		{"10.0.0.2:1234", "1.2.3.4, 198.51.100.1, 10.0.0.9", "198.51.100.1"}, // spoofed 1.2.3.4 ignored
		{"10.0.0.2:1234", "", "10.0.0.2"},
		{"10.0.0.2:1234", "garbage", "10.0.0.2"},
		{"[fd00::1]:443", "2001:db8::7", "2001:db8::7"},
		{"[::ffff:10.1.2.3]:80", "198.51.100.9", "198.51.100.9"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = tc.remote
		if tc.xff != "" {
			r.Header.Set("X-Forwarded-For", tc.xff)
		}
		if got := ClientIP(r, trusted); got.String() != tc.want {
			t.Errorf("ClientIP(%s, %q) = %s, want %s", tc.remote, tc.xff, got, tc.want)
		}
	}
}
