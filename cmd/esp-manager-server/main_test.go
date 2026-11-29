package main

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/richarddeweerd/esp-manager-server/internal/password"
)

// syncBuffer is a bytes.Buffer that the server goroutine and the test can share.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func testEnv(vars map[string]string) (env, *syncBuffer, *syncBuffer) {
	var stdout, stderr syncBuffer
	return env{
		stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr,
		getenv: func(name string) (string, bool) {
			v, ok := vars[name]
			return v, ok
		},
		readFile: os.ReadFile,
	}, &stdout, &stderr
}

func TestServeStartsOnAnEmptyVolume(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "data")
	pwFile := filepath.Join(t.TempDir(), "admin-password")
	if err := os.WriteFile(pwFile, []byte("a long enough password\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e, stdout, stderr := testEnv(map[string]string{
		"PUBLIC_URL": "https://updates.example.com", "TLS_MODE": "proxy", "HTTP_ADDR": "127.0.0.1:0",
		"DATA_DIR": dataDir, "ADMIN_USER": "admin", "ADMIN_PASSWORD_FILE": pwFile,
	})
	addrc := make(chan net.Addr, 1)
	e.ready = func(a net.Addr) { addrc <- a }

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() { done <- run(ctx, []string{"serve"}, e) }()

	var addr net.Addr
	select {
	case addr = <-addrc:
	case code := <-done:
		t.Fatalf("serve exited with %d: %s", code, stderr.String())
	case <-time.After(10 * time.Second):
		t.Fatal("serve didn't start listening")
	}

	resp, err := http.Get("http://" + addr.String() + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Errorf("GET /healthz: %s", resp.Status)
	}

	_, port, _ := net.SplitHostPort(addr.String())
	hc, _, hcErr := testEnv(map[string]string{"HTTP_ADDR": ":" + port})
	if code := run(context.Background(), []string{"healthcheck"}, hc); code != exitOK {
		t.Errorf("healthcheck: exit %d: %s", code, hcErr.String())
	}

	for _, p := range []string{"server.db", "images", "acme"} {
		if _, err := os.Stat(filepath.Join(dataDir, p)); err != nil {
			t.Errorf("%s wasn't created: %v", p, err)
		}
	}
	if st, err := os.Stat(dataDir); err == nil && st.Mode().Perm() != 0o700 {
		t.Errorf("the data folder has mode %v, want 0700", st.Mode().Perm())
	}

	cancel()
	select {
	case code := <-done:
		if code != exitOK {
			t.Errorf("serve exited with %d: %s", code, stderr.String())
		}
	case <-time.After(15 * time.Second):
		t.Fatal("serve didn't stop")
	}
	out := stdout.String()
	for _, want := range []string{`"msg":"starting"`, `"schema_version":1`, `"local_login":true`,
		`"oidc_login":false`, `"msg":"stopped"`} {
		if !strings.Contains(out, want) {
			t.Errorf("the log lacks %s:\n%s", want, out)
		}
	}
	if strings.Contains(out, "long enough") {
		t.Error("the log shows the password")
	}
}

func TestServeRefusesAnInvalidConfiguration(t *testing.T) {
	e, stdout, stderr := testEnv(map[string]string{"TLS_MODE": "proxy", "ADMIN_PASSWORD": "hunter2hunter2"})
	if code := run(context.Background(), nil, e); code != exitConfig {
		t.Errorf("exit %d, want %d", code, exitConfig)
	}
	msg := stderr.String()
	for _, want := range []string{"invalid configuration:", "PUBLIC_URL is required", "ADMIN_PASSWORD is refused"} {
		if !strings.Contains(msg, want) {
			t.Errorf("stderr lacks %q:\n%s", want, msg)
		}
	}
	if strings.Contains(msg, "hunter2") || stdout.String() != "" {
		t.Errorf("unexpected output: stdout %q, stderr %q", stdout.String(), msg)
	}
}

func TestServeSaysACMEIsNotAvailableYet(t *testing.T) {
	e, _, stderr := testEnv(map[string]string{"PUBLIC_URL": "https://updates.example.com",
		"DATA_DIR": t.TempDir(), "ADMIN_USER": "admin",
		"ADMIN_PASSWORD_HASH": "$argon2id$v=19$m=65536,t=2,p=4$c29tZXNhbHQ$GpZ3sK/oH9p7VIiV56G/64Zo/8GaUw434IimaPqxwCo"})
	var stdout syncBuffer
	e.stdout = &stdout
	if code := run(context.Background(), nil, e); code != exitFailed {
		t.Errorf("exit %d, want %d (%s)", code, exitFailed, stderr.String())
	}
	if !strings.Contains(stdout.String(), "TLS_MODE=acme isn't available yet") {
		t.Errorf("unexpected log %s", stdout.String())
	}
}

func TestHashPassword(t *testing.T) {
	e, stdout, stderr := testEnv(nil)
	e.stdin = strings.NewReader("correct horse battery\n")
	if code := run(context.Background(), []string{"hash-password"}, e); code != exitOK {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	h, err := password.Parse(strings.TrimSpace(stdout.String()))
	if err != nil || !h.Matches("correct horse battery") {
		t.Errorf("printed %q (%v)", stdout.String(), err)
	}

	e, _, stderr = testEnv(nil)
	e.stdin = strings.NewReader("short\n")
	if code := run(context.Background(), []string{"hash-password"}, e); code != exitFailed ||
		!strings.Contains(stderr.String(), "at least 12") {
		t.Errorf("a short password: exit %d, %q", code, stderr.String())
	}
}

func TestOtherCommands(t *testing.T) {
	e, stdout, _ := testEnv(nil)
	if code := run(context.Background(), []string{"version"}, e); code != exitOK ||
		stdout.String() != "esp-manager-server dev\n" {
		t.Errorf("version: %d %q", code, stdout.String())
	}
	e, _, stderr := testEnv(nil)
	if code := run(context.Background(), []string{"frobnicate"}, e); code != exitUsage ||
		!strings.Contains(stderr.String(), "unknown command") {
		t.Errorf("unknown command: %d %q", code, stderr.String())
	}
	e, _, _ = testEnv(map[string]string{"HTTP_ADDR": "127.0.0.1:1"})
	if code := run(context.Background(), []string{"healthcheck"}, e); code != exitFailed {
		t.Errorf("healthcheck without a server: exit %d", code)
	}
}
