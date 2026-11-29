package server

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/richarddeweerd/esp-manager-server/internal/config"
)

func acmeServer(t *testing.T) *Server {
	t.Helper()
	s, _ := newServer(t)
	s.cfg.TLSMode = config.TLSACME
	s.cfg.DataDir = t.TempDir()
	// A CA nobody answers at, so no test ever reaches a real one.
	s.cfg.ACMECA = "https://127.0.0.1:1/directory"
	return s
}

func TestPort80RedirectsToPublicURL(t *testing.T) {
	s := acmeServer(t)
	h := s.certManager().HTTPHandler(s.redirectToHTTPS())
	r := httptest.NewRequest("GET", "http://evil.example.net/thermostat/stable.json?x=1", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != http.StatusMovedPermanently ||
		rec.Header().Get("Location") != "https://updates.example.com/thermostat/stable.json?x=1" {
		t.Errorf("redirect: %d to %q", rec.Code, rec.Header().Get("Location"))
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/api/v1/products/x/releases", nil))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("POST on port 80: %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/healthz", nil))
	if rec.Code != 200 || rec.Body.String() != "ok\n" {
		t.Errorf("/healthz on port 80: %d %q", rec.Code, rec.Body)
	}

	// Challenges go to autocert, which knows no token here, rather than being redirected.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "http://updates.example.com/.well-known/acme-challenge/abc", nil))
	if rec.Code == http.StatusMovedPermanently {
		t.Error("an ACME challenge was redirected")
	}
}

func TestOnlyThePublicHostGetsACertificate(t *testing.T) {
	m := acmeServer(t).certManager()
	ctx := context.Background()
	if err := m.HostPolicy(ctx, "updates.example.com"); err != nil {
		t.Errorf("the public host is refused: %v", err)
	}
	for _, host := range []string{"example.com", "other.example.com", "127.0.0.1"} {
		if err := m.HostPolicy(ctx, host); err == nil {
			t.Errorf("%s is allowed", host)
		}
	}
	if m.Email != "" || m.Client.DirectoryURL != "https://127.0.0.1:1/directory" {
		t.Errorf("manager %+v", m)
	}
}

func TestACMEModeServesTLSAndPort80(t *testing.T) {
	s := acmeServer(t)
	plain, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.challengeAddr = plain.Addr().String()
	plain.Close() // free it for runACME; a race with another process is unlikely in a test
	s.httpsAddr = "127.0.0.1:0"

	ctx, cancel := context.WithCancel(context.Background())
	addrc := make(chan net.Addr, 1)
	done := make(chan error, 1)
	go func() { done <- s.runACME(ctx, func(a net.Addr) { addrc <- a }) }()
	var addr net.Addr
	select {
	case addr = <-addrc:
	case err := <-done:
		t.Fatalf("runACME: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("runACME didn't start")
	}

	// A host other than PUBLIC_URL's gets no certificate, and nothing asks the CA for one.
	conn, err := tls.Dial("tcp", addr.String(), &tls.Config{ServerName: "other.example.com",
		InsecureSkipVerify: true})
	if err == nil {
		conn.Close()
		t.Error("the TLS handshake for another host succeeded")
	} else if !strings.Contains(err.Error(), "internal error") && !strings.Contains(err.Error(), "handshake failure") {
		t.Logf("handshake error: %v", err)
	}

	resp, err := http.Get("http://" + s.challengeAddr + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Errorf("port 80 /healthz: %s", resp.Status)
	}

	cancel()
	if err := <-done; err != nil {
		t.Errorf("runACME after cancel: %v", err)
	}
	// autocert keeps its account key and certificates in DATA_DIR/acme; nothing was issued here.
	if entries, _ := os.ReadDir(filepath.Join(s.cfg.DataDir, "acme")); len(entries) != 0 {
		t.Errorf("acme cache has %d entries without any issuance", len(entries))
	}
}
