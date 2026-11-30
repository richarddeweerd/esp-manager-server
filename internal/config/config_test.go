package config

import (
	"errors"
	"io/fs"
	"net/netip"
	"strings"
	"testing"
)

// A hash of "correct horse", written by argon2-cffi.
const testHash = "$argon2id$v=19$m=65536,t=3,p=4$XPr0peC8TBXp8M+vRM1u9Q$0Dn7weU8asfxnyjw2tuLxJYvsUdfZA3QW+RYbvLIsUs"

type env map[string]string

func (e env) with(kv ...string) env {
	out := env{}
	for k, v := range e {
		out[k] = v
	}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] == "" {
			delete(out, kv[i])
		} else {
			out[kv[i]] = kv[i+1]
		}
	}
	return out
}

func (e env) getenv(name string) (string, bool) {
	v, ok := e[name]
	return v, ok
}

var files = map[string]string{
	"/run/secrets/admin":       "a long enough password\n",
	"/run/secrets/short":       "short\n",
	"/run/secrets/empty":       "\n",
	"/run/secrets/hash":        testHash + "\n",
	"/run/secrets/oidc-secret": "client-secret\n",
}

func readFile(name string) ([]byte, error) {
	if v, ok := files[name]; ok {
		return []byte(v), nil
	}
	return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
}

var minimal = env{"PUBLIC_URL": "https://updates.example.com", "ADMIN_USER": "admin",
	"ADMIN_PASSWORD_HASH": testHash}

var withOIDC = env{"PUBLIC_URL": "https://updates.example.com",
	"OIDC_ISSUER": "https://auth.example.com", "OIDC_CLIENT_ID": "esp-manager-server",
	"OIDC_CLIENT_SECRET": "client-secret", "OIDC_ADMIN_GROUP": "firmware-admins"}

func load(t *testing.T, e env) *Config {
	t.Helper()
	c, err := Load(e.getenv, readFile)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return c
}

func problems(t *testing.T, e env) []string {
	t.Helper()
	_, err := Load(e.getenv, readFile)
	var ce *Error
	if !errors.As(err, &ce) {
		t.Fatalf("Load accepted the configuration (err %v)", err)
	}
	return ce.Problems
}

// expectProblem checks that loading e fails with exactly one problem containing want.
func expectProblem(t *testing.T, e env, want string) {
	t.Helper()
	p := problems(t, e)
	if len(p) != 1 || !strings.Contains(p[0], want) {
		t.Errorf("want one problem containing %q, got %q", want, p)
	}
}

func TestDefaults(t *testing.T) {
	c := load(t, minimal)
	if c.PublicURL.String() != "https://updates.example.com" || c.TLSMode != TLSACME ||
		c.DataDir != "/data" || c.HTTPAddr != ":8080" || c.ACMECA != LetsEncrypt ||
		c.MaxImageSize != 4<<20 || c.OIDC != nil || len(c.TrustedProxies) != 0 || c.JournalMode != JournalWAL {
		t.Errorf("unexpected defaults: %+v", c)
	}
	if !c.LocalLogin() || c.AdminUser != "admin" || !c.AdminPassword.Matches("correct horse") {
		t.Error("the local account isn't set up from ADMIN_USER and ADMIN_PASSWORD_HASH")
	}
}

func TestEverything(t *testing.T) {
	c := load(t, withOIDC.with("PUBLIC_URL", "https://Updates.Example.com:8443/", "TLS_MODE", "proxy",
		"HTTP_ADDR", "127.0.0.1:9000", "DATA_DIR", "/srv/updates", "ACME_EMAIL", "ops@example.com",
		"TRUSTED_PROXIES", "10.0.0.0/8, 192.168.1.7 ,fd00::/8", "OIDC_GROUPS_CLAIM", "roles",
		"MAX_IMAGE_SIZE", "8MiB", "ADMIN_USER", "breakglass", "ADMIN_PASSWORD_FILE", "/run/secrets/admin"))
	if c.PublicURL.String() != "https://updates.example.com:8443" || c.TLSMode != TLSProxy ||
		c.HTTPAddr != "127.0.0.1:9000" || c.DataDir != "/srv/updates" || c.MaxImageSize != 8<<20 {
		t.Errorf("unexpected values: %+v", c)
	}
	want := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("192.168.1.7/32"),
		netip.MustParsePrefix("fd00::/8")}
	if len(c.TrustedProxies) != len(want) {
		t.Fatalf("TrustedProxies %v", c.TrustedProxies)
	}
	for i := range want {
		if c.TrustedProxies[i] != want[i] {
			t.Errorf("TrustedProxies[%d] = %v, want %v", i, c.TrustedProxies[i], want[i])
		}
	}
	if c.OIDC == nil || c.OIDC.GroupsClaim != "roles" || c.OIDC.AdminGroup != "firmware-admins" {
		t.Errorf("OIDC %+v", c.OIDC)
	}
	if !c.AdminPassword.Matches("a long enough password") {
		t.Error("ADMIN_PASSWORD_FILE isn't the password")
	}
}

func TestOIDCAlone(t *testing.T) {
	c := load(t, withOIDC)
	if c.LocalLogin() || c.OIDC == nil || c.OIDC.GroupsClaim != "groups" {
		t.Errorf("unexpected %+v", c)
	}
}

func TestSecretsFromFiles(t *testing.T) {
	c := load(t, withOIDC.with("OIDC_CLIENT_SECRET", "", "OIDC_CLIENT_SECRET_FILE", "/run/secrets/oidc-secret",
		"ADMIN_USER", "admin", "ADMIN_PASSWORD_HASH_FILE", "/run/secrets/hash"))
	if c.OIDC.ClientSecret != "client-secret" || !c.AdminPassword.Matches("correct horse") {
		t.Error("secrets aren't read from their _FILE")
	}
}

func TestRefuses(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  env
		want string
	}{
		{"no PUBLIC_URL", minimal.with("PUBLIC_URL", ""), "PUBLIC_URL is required"},
		{"http PUBLIC_URL", minimal.with("PUBLIC_URL", "http://updates.example.com"), "must start with https://"},
		{"http behind a proxy", minimal.with("TLS_MODE", "proxy", "PUBLIC_URL", "http://u.example.com"), "must start with https://"},
		{"relative PUBLIC_URL", minimal.with("PUBLIC_URL", "updates.example.com"), "isn't an absolute URL"},
		{"PUBLIC_URL with a path", minimal.with("PUBLIC_URL", "https://example.com/updates"), "just scheme and host"},
		{"PUBLIC_URL with a query", minimal.with("PUBLIC_URL", "https://example.com/?a=b"), "just scheme and host"},
		{"acme on another port", minimal.with("PUBLIC_URL", "https://updates.example.com:8443"), "default port 443"},
		{"acme with an IP address", minimal.with("PUBLIC_URL", "https://192.0.2.1"), "needs a host name"},
		{"unknown TLS_MODE", minimal.with("TLS_MODE", "letsencrypt"), "TLS_MODE is \"letsencrypt\""},
		{"bad HTTP_ADDR", minimal.with("TLS_MODE", "proxy", "HTTP_ADDR", "8080"), "HTTP_ADDR \"8080\""},
		{"HTTP_ADDR port out of range", minimal.with("TLS_MODE", "proxy", "HTTP_ADDR", ":70000"), "no valid port"},
		{"relative DATA_DIR", minimal.with("DATA_DIR", "data"), "DATA_DIR must be an absolute path"},
		{"bad ACME_EMAIL", minimal.with("ACME_EMAIL", "ops"), "ACME_EMAIL"},
		{"http ACME_CA", minimal.with("ACME_CA", "http://ca.example.com/dir"), "ACME_CA"},
		{"unknown SQLITE_JOURNAL_MODE", minimal.with("SQLITE_JOURNAL_MODE", "truncate"), "SQLITE_JOURNAL_MODE is \"truncate\""},
		{"bad TRUSTED_PROXIES", minimal.with("TRUSTED_PROXIES", "10.0.0.0/8,proxy"), "\"proxy\" isn't an address"},
		{"no login at all", env{"PUBLIC_URL": "https://updates.example.com"}, "no way to log in"},
		{"plain ADMIN_PASSWORD", minimal.with("ADMIN_PASSWORD", "hunter2hunter2"), "ADMIN_PASSWORD is refused"},
		{"plain ADMIN_PASSWORD only", env{"PUBLIC_URL": "https://u.example.com", "ADMIN_USER": "a",
			"ADMIN_PASSWORD": "hunter2hunter2"}, "ADMIN_PASSWORD is refused"},
		{"hash and file", minimal.with("ADMIN_PASSWORD_FILE", "/run/secrets/admin"), "not both"},
		{"hash and hash file", minimal.with("ADMIN_PASSWORD_HASH_FILE", "/run/secrets/hash"), "not both"},
		{"bad hash", minimal.with("ADMIN_PASSWORD_HASH", "$2b$12$abc"), "ADMIN_PASSWORD_HASH"},
		{"missing password file", minimal.with("ADMIN_PASSWORD_HASH", "", "ADMIN_PASSWORD_FILE", "/run/secrets/nope"), "can't read /run/secrets/nope"},
		{"empty password file", minimal.with("ADMIN_PASSWORD_HASH", "", "ADMIN_PASSWORD_FILE", "/run/secrets/empty"), "is empty"},
		{"short password", minimal.with("ADMIN_PASSWORD_HASH", "", "ADMIN_PASSWORD_FILE", "/run/secrets/short"), "at least 12"},
		{"user without password", minimal.with("ADMIN_PASSWORD_HASH", ""), "without ADMIN_PASSWORD_HASH"},
		{"password without user", minimal.with("ADMIN_USER", ""), "ADMIN_USER is required"},
		{"user with a colon", minimal.with("ADMIN_USER", "ad:min"), "ADMIN_USER \"ad:min\""},
		{"OIDC without a secret", withOIDC.with("OIDC_CLIENT_SECRET", ""), "missing OIDC_CLIENT_SECRET"},
		{"OIDC without an issuer or ID", withOIDC.with("OIDC_ISSUER", "", "OIDC_CLIENT_ID", ""), "missing OIDC_CLIENT_ID, OIDC_ISSUER"},
		{"OIDC without a group", withOIDC.with("OIDC_ADMIN_GROUP", ""), "OIDC_ADMIN_GROUP is required"},
		{"http issuer", withOIDC.with("OIDC_ISSUER", "http://auth.example.com"), "OIDC_ISSUER"},
		{"group without OIDC", minimal.with("OIDC_ADMIN_GROUP", "admins"), "without OIDC_ISSUER"},
		{"secret and secret file", withOIDC.with("OIDC_CLIENT_SECRET_FILE", "/run/secrets/oidc-secret"), "not both"},
		{"bad MAX_IMAGE_SIZE", minimal.with("MAX_IMAGE_SIZE", "4MB"), "MAX_IMAGE_SIZE"},
		{"small MAX_IMAGE_SIZE", minimal.with("MAX_IMAGE_SIZE", "1KiB"), "outside 64KiB to 32MiB"},
		{"huge MAX_IMAGE_SIZE", minimal.with("MAX_IMAGE_SIZE", "1GiB"), "outside 64KiB to 32MiB"},
	} {
		t.Run(tc.name, func(t *testing.T) { expectProblem(t, tc.env, tc.want) })
	}
}

func TestReportsEveryProblem(t *testing.T) {
	p := problems(t, env{"TLS_MODE": "tls", "ADMIN_PASSWORD": "x", "MAX_IMAGE_SIZE": "big"})
	if len(p) != 5 {
		t.Errorf("want 5 problems, got %d: %q", len(p), p)
	}
	err := (&Error{Problems: p}).Error()
	if !strings.HasPrefix(err, "invalid configuration:\n  - ") {
		t.Errorf("unexpected message %q", err)
	}
}

func TestSecretsAreNeverInProblems(t *testing.T) {
	e := minimal.with("ADMIN_PASSWORD", "hunter2hunter2", "OIDC_CLIENT_SECRET", "s3cr3t-value")
	for _, p := range problems(t, e) {
		if strings.Contains(p, "hunter2") || strings.Contains(p, "s3cr3t") {
			t.Errorf("a problem shows a secret: %q", p)
		}
	}
}

func TestParseSize(t *testing.T) {
	for in, want := range map[string]int64{"4194304": 4 << 20, "4MiB": 4 << 20, "512 KiB": 512 << 10,
		"1GiB": 1 << 30, "0": 0} {
		if n, err := ParseSize(in); err != nil || n != want {
			t.Errorf("ParseSize(%q) = %d, %v; want %d", in, n, err, want)
		}
	}
	for _, in := range []string{"", "4MB", "4 M", "-1", "1.5MiB", "MiB", "99999999999999GiB"} {
		if _, err := ParseSize(in); err == nil {
			t.Errorf("ParseSize(%q) accepted", in)
		}
	}
}

func TestJournalMode(t *testing.T) {
	for value, want := range map[string]string{"wal": JournalWAL, "WAL": JournalWAL, " delete ": JournalDelete,
		"Delete": JournalDelete} {
		if c := load(t, minimal.with("SQLITE_JOURNAL_MODE", value)); c.JournalMode != want {
			t.Errorf("SQLITE_JOURNAL_MODE=%q gives %q, want %q", value, c.JournalMode, want)
		}
	}
}
