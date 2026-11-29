package server

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"path/filepath"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

// runACME serves HTTPS on 443 with a certificate for PUBLIC_URL's host from ACME_CA (Let's
// Encrypt by default), got and renewed by autocert through TLS-ALPN-01 on 443 or HTTP-01 on 80.
// Certificates and the ACME account key are kept in /data/acme. Port 80 answers challenges and
// /healthz, and redirects everything else to https://; devices never use it.
func (s *Server) runACME(ctx context.Context, ready func(net.Addr)) error {
	m := s.certManager()

	httpsLn, err := net.Listen("tcp", s.httpsAddr)
	if err != nil {
		return err
	}
	challengeLn, err := net.Listen("tcp", s.challengeAddr)
	if err != nil {
		httpsLn.Close()
		return err
	}
	if ready != nil {
		ready(httpsLn.Addr())
	}

	https := s.newHTTPServer(s.handler)
	https.TLSConfig = m.TLSConfig()
	https.TLSConfig.MinVersion = tls.VersionTLS12
	plain := s.newHTTPServer(s.logRequests(m.HTTPHandler(s.redirectToHTTPS())))
	return s.serve(ctx, listening{https, httpsLn}, listening{plain, challengeLn})
}

func (s *Server) certManager() *autocert.Manager {
	return &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		Cache:      autocert.DirCache(filepath.Join(s.cfg.DataDir, "acme")),
		HostPolicy: autocert.HostWhitelist(s.cfg.PublicURL.Hostname()),
		Email:      s.cfg.ACMEEmail,
		Client:     &acme.Client{DirectoryURL: s.cfg.ACMECA},
	}
}

// redirectToHTTPS is port 80 apart from ACME challenges: /healthz for the container's health
// check, and a redirect to PUBLIC_URL for browsers. The redirect is built from PUBLIC_URL, never
// from the Host header.
func (s *Server) redirectToHTTPS() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			s.healthz(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			deviceError(w, http.StatusBadRequest, "use "+s.cfg.PublicURL.String())
			return
		}
		target := *s.cfg.PublicURL
		target.Path = r.URL.Path
		target.RawQuery = r.URL.RawQuery
		http.Redirect(w, r, target.String(), http.StatusMovedPermanently)
	})
}
