package main

import (
	"bytes"
	"context"
	"database/sql"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/richarddeweerd/esp-manager-server/internal/password"
	"github.com/richarddeweerd/esp-manager-server/internal/store"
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
	hc, _, hcErr := testEnv(map[string]string{"TLS_MODE": "proxy", "HTTP_ADDR": ":" + port})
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
	for _, want := range []string{`"msg":"starting"`, `"schema_version":6`, `"local_login":true`,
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
	e, _, _ = testEnv(map[string]string{"TLS_MODE": "proxy", "HTTP_ADDR": "127.0.0.1:1"})
	if code := run(context.Background(), []string{"healthcheck"}, e); code != exitFailed {
		t.Errorf("healthcheck without a server: exit %d", code)
	}
}

func TestManagementCommands(t *testing.T) {
	dataDir := t.TempDir()
	vars := map[string]string{"DATA_DIR": dataDir}
	cmd := func(stdin string, args ...string) (int, string, string) {
		e, stdout, stderr := testEnv(vars)
		e.stdin = strings.NewReader(stdin)
		code := run(context.Background(), args, e)
		return code, stdout.String(), stderr.String()
	}
	key := filepath.Join("..", "..", "internal", "server", "testdata", "signed", "public.pem")

	if code, out, errOut := cmd("", "add-product", "thermostat", key); code != exitOK || !strings.Contains(out, "added thermostat") {
		t.Fatalf("add-product: %d %q %q", code, out, errOut)
	}
	if code, _, errOut := cmd("", "add-product", "thermostat", key); code != exitFailed || errOut == "" {
		t.Errorf("adding it twice: %d", code)
	}
	if code, _, errOut := cmd("", "add-product", "admin", key); code != exitFailed || !strings.Contains(errOut, "server's own paths") {
		t.Errorf("a reserved name: %d %q", code, errOut)
	}
	if code, _, errOut := cmd("", "add-product", "heater", "main.go"); code != exitFailed || !strings.Contains(errOut, "Public Key") {
		t.Errorf("not a key: %d %q", code, errOut)
	}

	code, out, errOut := cmd("", "add-key", "thermostat", "gitlab ci", "beta,stable")
	apiKey := strings.TrimSpace(out)
	if code != exitOK || !strings.HasPrefix(apiKey, "espms_") {
		t.Fatalf("add-key: %d %q %q", code, out, errOut)
	}
	if code, _, _ := cmd("", "add-key", "heater", "x"); code != exitFailed {
		t.Errorf("a key for no product: %d", code)
	}
	if code, out, _ := cmd("short\n", "set-device-token", "thermostat"); code != exitFailed {
		t.Errorf("a short token: %d %q", code, out)
	}
	if code, _, errOut := cmd("a long device token\n", "set-device-token", "thermostat"); code != exitFailed || !strings.Contains(errOut, "no spaces") {
		t.Errorf("a token with spaces: %d %q", code, errOut)
	}
	if code, out, _ := cmd("a-long-device-token\n", "set-device-token", "thermostat"); code != exitOK || !strings.Contains(out, "now needs") {
		t.Errorf("set-device-token: %d %q", code, out)
	}

	db, err := store.Open(context.Background(), filepath.Join(dataDir, "server.db"), "wal")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	k, err := store.AuthenticateAPIKey(context.Background(), db, apiKey)
	if err != nil || k.Product != "thermostat" || k.Name != "gitlab ci" || !k.Allows("beta") || k.Allows("nightly") {
		t.Fatalf("the key: %+v %v", k, err)
	}
	p, _ := store.ProductByName(context.Background(), db, "thermostat")
	if !p.RequiresToken() || !p.TokenMatches("a-long-device-token") {
		t.Error("the device token isn't set")
	}

	if code, out, errOut := cmd("", "revoke-key", apiKey); code != exitOK || !strings.Contains(out, "revoked "+k.ID) {
		t.Errorf("revoke-key: %d %q %q", code, out, errOut)
	}
	if _, err := store.AuthenticateAPIKey(context.Background(), db, apiKey); err == nil {
		t.Error("the revoked key still works")
	}
	if code, _, _ := cmd("", "revoke-key", k.ID); code != exitFailed {
		t.Error("revoking twice worked")
	}
	if code, _, _ := cmd("", "add-key", "thermostat"); code != exitUsage {
		t.Error("add-key without a name")
	}

	// Groups.
	if code, out, errOut := cmd("", "add-group", "Thermostats", "every revision"); code != exitOK || !strings.Contains(out, "added the group Thermostats") {
		t.Errorf("add-group: %d %q %q", code, out, errOut)
	}
	if code, _, errOut := cmd("", "add-group", "thermostats"); code != exitFailed || !strings.Contains(errOut, "already") {
		t.Errorf("add-group twice: %d %q", code, errOut)
	}
	if code, out, errOut := cmd("", "set-group", "thermostat", "thermostats"); code != exitOK || !strings.Contains(out, "is in thermostats now") {
		t.Errorf("set-group: %d %q %q", code, out, errOut)
	}
	if p, _ := store.ProductByName(context.Background(), db, "thermostat"); p.GroupID == 0 {
		t.Error("set-group didn't put the product in the group")
	}
	if code, _, errOut := cmd("", "set-group", "thermostat", "nothing"); code != exitFailed || !strings.Contains(errOut, `no group "nothing"`) {
		t.Errorf("set-group to an unknown group: %d %q", code, errOut)
	}
	if code, out, _ := cmd("", "set-group", "thermostat", "-"); code != exitOK || !strings.Contains(out, "in no group") {
		t.Errorf("set-group -: %d %q", code, out)
	}
	if code, _, _ := cmd("", "set-group", "thermostat"); code != exitUsage {
		t.Error("set-group without a group")
	}

	// A product without its own key uses its group's, and keeps it when it leaves.
	if code, out, errOut := cmd("", "add-product", "thermostat-r2"); code != exitOK || !strings.Contains(out, "added thermostat-r2") {
		t.Errorf("add-product without a key: %d %q %q", code, out, errOut)
	}
	if code, _, errOut := cmd("", "set-group-key", "nothing", key); code != exitFailed || !strings.Contains(errOut, `no group "nothing"`) {
		t.Errorf("set-group-key for an unknown group: %d %q", code, errOut)
	}
	if code, out, errOut := cmd("", "set-group-key", "Thermostats", key); code != exitOK || !strings.Contains(out, "Public Key is") {
		t.Errorf("set-group-key: %d %q %q", code, out, errOut)
	}
	cmd("", "set-group", "thermostat-r2", "Thermostats")
	if code, out, errOut := cmd("", "set-group-key", "Thermostats", "none"); code != exitOK || !strings.Contains(out, "no Public Key now") ||
		!strings.Contains(out, "applies to: thermostat-r2") {
		t.Errorf("removing the group's key: %d %q %q", code, out, errOut)
	}
	if code, _, errOut := cmd("", "set-public-key", "thermostat-r2", "main.go"); code != exitFailed || !strings.Contains(errOut, "Public Key") {
		t.Errorf("a broken key: %d %q", code, errOut)
	}
	if code, out, errOut := cmd("", "set-public-key", "thermostat-r2", key); code != exitOK || !strings.Contains(out, "thermostat-r2's Public Key is") {
		t.Errorf("set-public-key: %d %q %q", code, out, errOut)
	}
	cmd("", "set-group-key", "Thermostats", key)
	if code, out, _ := cmd("", "set-public-key", "thermostat-r2", "none"); code != exitOK || !strings.Contains(out, "uses the Public Key of group Thermostats") {
		t.Errorf("back to the group's key: %d %q", code, out)
	}
	if code, out, _ := cmd("", "set-group", "thermostat-r2", "-"); code != exitOK || !strings.Contains(out, "keeps its old group's Public Key") {
		t.Errorf("leaving the group: %d %q", code, out)
	}

	// A group API key, revoked like any other.
	if code, _, errOut := cmd("", "add-group-key", "nothing", "ci"); code != exitFailed || !strings.Contains(errOut, `no group "nothing"`) {
		t.Errorf("add-group-key for an unknown group: %d %q", code, errOut)
	}
	code, out, errOut = cmd("", "add-group-key", "Thermostats", "ci", "beta")
	if code != exitOK || !strings.HasPrefix(out, "espms_") {
		t.Fatalf("add-group-key: %d %q %q", code, out, errOut)
	}
	if code, out, errOut := cmd("", "revoke-key", strings.TrimSpace(out)); code != exitOK || !strings.Contains(out, "revoked") {
		t.Errorf("revoking a group key: %d %q %q", code, out, errOut)
	}

	var actions int
	db.QueryRow(`SELECT count(*) FROM audit_log WHERE actor = 'command line'`).Scan(&actions)
	if actions != 17 {
		t.Errorf("%d audit entries, want 17 (product, key, token, revoke, group, set-group twice, product, group key three times, set-group twice, product key twice, group API key, revoke)", actions)
	}
}

func TestManagementCommandsUseTheServersJournalMode(t *testing.T) {
	dataDir := t.TempDir()
	key := filepath.Join("..", "..", "internal", "server", "testdata", "signed", "public.pem")
	e, _, stderr := testEnv(map[string]string{"DATA_DIR": dataDir, "SQLITE_JOURNAL_MODE": "delete"})
	if code := run(context.Background(), []string{"add-product", "thermostat", key}, e); code != exitOK {
		t.Fatalf("add-product: %d %q", code, stderr)
	}
	// WAL mode is recorded in the file, so a plain connection sees it after the command.
	raw, err := sql.Open("sqlite", filepath.Join(dataDir, "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var mode string
	if err := raw.QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil || mode != "delete" {
		t.Errorf("journal mode %q (%v) after a command with SQLITE_JOURNAL_MODE=delete", mode, err)
	}
	e, _, stderr = testEnv(map[string]string{"DATA_DIR": dataDir, "SQLITE_JOURNAL_MODE": "memory"})
	if code := run(context.Background(), []string{"revoke-key", "abc"}, e); code != exitConfig ||
		!strings.Contains(stderr.String(), "SQLITE_JOURNAL_MODE") {
		t.Errorf("an unknown journal mode: %d %q", code, stderr)
	}
}
