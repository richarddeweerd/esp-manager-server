// Package config reads the server's configuration from environment variables.
//
// Every secret can also be given as <NAME>_FILE, the path of a file that holds it, for Docker
// secrets. Load reports every problem it finds at once, so a broken configuration is fixed in one
// go rather than one restart per mistake.
package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/richarddeweerd/esp-manager-server/internal/password"
)

// TLSMode says who does TLS.
type TLSMode string

const (
	// TLSACME serves HTTPS on 443 with a certificate from an ACME CA, Let's Encrypt by default.
	TLSACME TLSMode = "acme"
	// TLSProxy serves plain HTTP on HTTPAddr for a reverse proxy that does TLS.
	TLSProxy TLSMode = "proxy"
)

// Defaults.
const (
	DefaultDataDir      = "/data"
	DefaultHTTPAddr     = ":8080"
	DefaultGroupsClaim  = "groups"
	DefaultMaxImageSize = 4 << 20
	LetsEncrypt         = "https://acme-v02.api.letsencrypt.org/directory"
)

// Limits on MAX_IMAGE_SIZE. The largest ESP32 app slot is 8 MiB on 16 MiB of flash; boards with
// 32 MiB can have bigger ones, so the limit leaves room.
const (
	minImageSize = 64 << 10
	maxImageSize = 32 << 20
)

// Config is the server's validated configuration.
type Config struct {
	// PublicURL is the address devices and browsers use, https with no path, query or fragment.
	PublicURL *url.URL
	DataDir   string

	TLSMode   TLSMode
	ACMEEmail string
	ACMECA    string
	HTTPAddr  string
	// TrustedProxies are the networks whose X-Forwarded-For is believed.
	TrustedProxies []netip.Prefix

	// AdminUser and AdminPassword are the break-glass account; both empty without one.
	AdminUser     string
	AdminPassword *password.Hash

	// OIDC is nil without an OIDC provider.
	OIDC *OIDC

	MaxImageSize int64
	// JournalMode is SQLite's journal mode: JournalWAL, or JournalDelete for a DATA_DIR on NFS.
	JournalMode string
}

// OIDC is the OIDC provider's configuration.
type OIDC struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	AdminGroup   string
	GroupsClaim  string
}

// LocalLogin reports whether the break-glass account is configured.
func (c *Config) LocalLogin() bool { return c.AdminPassword != nil }

// Getenv looks up an environment variable, like os.LookupEnv.
type Getenv func(name string) (string, bool)

// ReadFile reads a file, like os.ReadFile.
type ReadFile func(name string) ([]byte, error)

// Error lists every problem with a configuration.
type Error struct{ Problems []string }

func (e *Error) Error() string {
	return "invalid configuration:\n  - " + strings.Join(e.Problems, "\n  - ")
}

// SQLite journal modes, set with SQLITE_JOURNAL_MODE. WAL is faster and lets readers carry on
// during a write, but needs shared memory, which network file systems such as NFS don't offer.
const (
	JournalWAL    = "wal"
	JournalDelete = "delete"
)

// JournalMode reads SQLITE_JOURNAL_MODE. The server and the management commands both use it, so
// they never open the database in different modes.
func JournalMode(getenv Getenv) (string, error) {
	v, _ := getenv("SQLITE_JOURNAL_MODE")
	switch mode := strings.ToLower(strings.TrimSpace(v)); mode {
	case "", JournalWAL:
		return JournalWAL, nil
	case JournalDelete:
		return JournalDelete, nil
	default:
		return "", fmt.Errorf("SQLITE_JOURNAL_MODE is %q; it must be wal or delete", v)
	}
}

// FromEnvironment reads the configuration from the process environment and the file system.
func FromEnvironment() (*Config, error) { return Load(os.LookupEnv, os.ReadFile) }

// Load reads and checks the configuration. A problem with it is an *Error.
func Load(getenv Getenv, readFile ReadFile) (*Config, error) {
	l := &loader{getenv: getenv, readFile: readFile}
	c := &Config{
		DataDir:      l.value("DATA_DIR", DefaultDataDir),
		HTTPAddr:     l.value("HTTP_ADDR", DefaultHTTPAddr),
		ACMEEmail:    l.value("ACME_EMAIL", ""),
		ACMECA:       l.value("ACME_CA", LetsEncrypt),
		MaxImageSize: DefaultMaxImageSize,
	}

	if mode, err := JournalMode(getenv); err != nil {
		l.problem("%v", err)
	} else {
		c.JournalMode = mode
	}

	c.TLSMode = TLSMode(l.value("TLS_MODE", string(TLSACME)))
	if c.TLSMode != TLSACME && c.TLSMode != TLSProxy {
		l.problem("TLS_MODE is %q; it must be acme or proxy", c.TLSMode)
	}

	c.PublicURL = l.publicURL(c.TLSMode)

	if !strings.HasPrefix(c.DataDir, "/") {
		l.problem("DATA_DIR must be an absolute path, not %q", c.DataDir)
	}
	if c.TLSMode == TLSProxy {
		if _, port, err := net.SplitHostPort(c.HTTPAddr); err != nil {
			l.problem("HTTP_ADDR %q isn't host:port or :port", c.HTTPAddr)
		} else if n, err := strconv.Atoi(port); err != nil || n < 0 || n > 65535 {
			l.problem("HTTP_ADDR %q has no valid port", c.HTTPAddr)
		}
	}
	if c.ACMEEmail != "" && !strings.Contains(c.ACMEEmail, "@") {
		l.problem("ACME_EMAIL %q isn't an email address", c.ACMEEmail)
	}
	if u, err := url.Parse(c.ACMECA); err != nil || u.Scheme != "https" || u.Host == "" {
		l.problem("ACME_CA %q isn't an https:// URL", c.ACMECA)
	}

	c.TrustedProxies = l.trustedProxies()
	c.AdminUser, c.AdminPassword = l.localAccount()
	c.OIDC = l.oidc()
	if c.AdminPassword == nil && c.OIDC == nil && !l.loginProblem {
		l.problem("there's no way to log in: set ADMIN_USER with ADMIN_PASSWORD_HASH or " +
			"ADMIN_PASSWORD_FILE, or OIDC_ISSUER, OIDC_CLIENT_ID and OIDC_CLIENT_SECRET, or both")
	}

	if s := l.value("MAX_IMAGE_SIZE", ""); s != "" {
		if n, err := ParseSize(s); err != nil {
			l.problem("MAX_IMAGE_SIZE: %v", err)
		} else if n < minImageSize || n > maxImageSize {
			l.problem("MAX_IMAGE_SIZE %s is outside 64KiB to 32MiB", s)
		} else {
			c.MaxImageSize = n
		}
	}

	if len(l.problems) > 0 {
		return nil, &Error{Problems: l.problems}
	}
	return c, nil
}

type loader struct {
	getenv   Getenv
	readFile ReadFile
	problems []string
	// loginProblem is set when a login setting is wrong, so that "there's no way to log in"
	// doesn't pile on top of the actual mistake.
	loginProblem bool
}

func (l *loader) problem(format string, args ...any) {
	l.problems = append(l.problems, fmt.Sprintf(format, args...))
}

// value returns a plain setting, or def when it's unset or empty.
func (l *loader) value(name, def string) string {
	if v, ok := l.getenv(name); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return def
}

// secret returns a secret given as name or as a file named by name_FILE, trimmed of surrounding
// whitespace (files usually end in a newline), and whether either was set, also when reading it
// failed. Setting both is a problem.
func (l *loader) secret(name string) (string, bool) {
	v, _ := l.getenv(name)
	file, _ := l.getenv(name + "_FILE")
	switch {
	case v != "" && file != "":
		l.problem("set %s or %s_FILE, not both", name, name)
		return "", true
	case file != "":
		return l.file(name+"_FILE", file), true
	}
	return strings.TrimSpace(v), v != ""
}

func (l *loader) file(name, path string) string {
	data, err := l.readFile(path)
	if err != nil {
		l.problem("%s: can't read %s: %v", name, path, unwrapPath(err))
		return ""
	}
	v := strings.TrimSpace(string(data))
	if v == "" {
		l.problem("%s: %s is empty", name, path)
	}
	return v
}

// unwrapPath drops the path from an *os.PathError, which the message already names.
func unwrapPath(err error) error {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

func (l *loader) publicURL(mode TLSMode) *url.URL {
	raw := l.value("PUBLIC_URL", "")
	if raw == "" {
		l.problem("PUBLIC_URL is required: the https:// address devices and browsers use, " +
			"such as https://updates.example.com")
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Opaque != "" {
		l.problem("PUBLIC_URL %q isn't an absolute URL", raw)
		return nil
	}
	ok := true
	if u.Scheme != "https" {
		l.problem("PUBLIC_URL must start with https://, also behind a proxy, since devices " +
			"only fetch updates over HTTPS")
		ok = false
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		l.problem("PUBLIC_URL must be just scheme and host, such as https://updates.example.com, "+
			"not %q", raw)
		ok = false
	}
	if mode == TLSACME && u.Port() != "" && u.Port() != "443" {
		l.problem("with TLS_MODE=acme, PUBLIC_URL must use the default port 443, since " +
			"Let's Encrypt only checks there; use TLS_MODE=proxy for another port")
		ok = false
	}
	if mode == TLSACME && net.ParseIP(u.Hostname()) != nil {
		l.problem("with TLS_MODE=acme, PUBLIC_URL needs a host name, not an IP address")
		ok = false
	}
	if !ok {
		return nil
	}
	return &url.URL{Scheme: "https", Host: strings.ToLower(u.Host)}
}

func (l *loader) trustedProxies() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range strings.Split(l.value("TRUSTED_PROXIES", ""), ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
		} else if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		} else {
			l.problem("TRUSTED_PROXIES: %q isn't an address or CIDR", s)
		}
	}
	return out
}

func (l *loader) localAccount() (string, *password.Hash) {
	user := l.value("ADMIN_USER", "")
	plain, _ := l.getenv("ADMIN_PASSWORD")
	if plain != "" {
		l.problem("ADMIN_PASSWORD is refused, since docker inspect would show it: use " +
			"ADMIN_PASSWORD_HASH (esp-manager-server hash-password writes one) or " +
			"ADMIN_PASSWORD_FILE")
		l.loginProblem = true
	}
	hashText, hashGiven := l.secret("ADMIN_PASSWORD_HASH")
	file, _ := l.getenv("ADMIN_PASSWORD_FILE")
	given := hashGiven || file != "" || plain != ""

	var hash *password.Hash
	switch {
	case hashGiven && file != "":
		l.problem("set ADMIN_PASSWORD_HASH or ADMIN_PASSWORD_FILE, not both")
	case hashText != "":
		h, err := password.Parse(hashText)
		if err != nil {
			l.problem("ADMIN_PASSWORD_HASH: %v", err)
		}
		hash = h
	case file != "":
		pw := l.file("ADMIN_PASSWORD_FILE", file)
		switch {
		case pw == "":
		case len(pw) < 12:
			l.problem("ADMIN_PASSWORD_FILE: the password must have at least 12 characters")
		default:
			h, err := password.New(pw)
			if err != nil {
				l.problem("ADMIN_PASSWORD_FILE: %v", err)
			}
			hash = h
		}
	}
	if given && hash == nil {
		l.loginProblem = true
	}

	switch {
	case user == "" && given:
		l.problem("ADMIN_USER is required with a password")
		l.loginProblem = true
		return "", nil
	case user != "" && !given:
		l.problem("ADMIN_USER is set without ADMIN_PASSWORD_HASH or ADMIN_PASSWORD_FILE")
		l.loginProblem = true
		return "", nil
	case user != "" && !validUser(user):
		l.problem("ADMIN_USER %q must be 1–64 printable characters without spaces or colons", user)
		l.loginProblem = true
		return "", nil
	}
	if hash == nil {
		return "", nil
	}
	return user, hash
}

func validUser(s string) bool {
	if len(s) > 64 {
		return false
	}
	for _, r := range s {
		if r <= ' ' || r == ':' || r == 0x7f {
			return false
		}
	}
	return true
}

func (l *loader) oidc() *OIDC {
	o := &OIDC{
		Issuer:      l.value("OIDC_ISSUER", ""),
		ClientID:    l.value("OIDC_CLIENT_ID", ""),
		AdminGroup:  l.value("OIDC_ADMIN_GROUP", ""),
		GroupsClaim: l.value("OIDC_GROUPS_CLAIM", DefaultGroupsClaim),
	}
	secret, secretGiven := l.secret("OIDC_CLIENT_SECRET")
	o.ClientSecret = secret
	set := 0
	for _, v := range []bool{o.Issuer != "", o.ClientID != "", secretGiven} {
		if v {
			set++
		}
	}
	if set == 0 {
		if o.AdminGroup != "" {
			l.problem("OIDC_ADMIN_GROUP is set without OIDC_ISSUER, OIDC_CLIENT_ID and OIDC_CLIENT_SECRET")
			l.loginProblem = true
		}
		return nil
	}
	l.loginProblem = true // cleared below when it's complete
	ok := true
	if set != 3 {
		var missing []string
		for name, v := range map[string]bool{"OIDC_ISSUER": o.Issuer != "",
			"OIDC_CLIENT_ID": o.ClientID != "", "OIDC_CLIENT_SECRET": secretGiven} {
			if !v {
				missing = append(missing, name)
			}
		}
		slices.Sort(missing)
		l.problem("OIDC needs OIDC_ISSUER, OIDC_CLIENT_ID and OIDC_CLIENT_SECRET; missing %s",
			strings.Join(missing, ", "))
		ok = false
	}
	if o.Issuer != "" {
		if u, err := url.Parse(o.Issuer); err != nil || u.Scheme != "https" || u.Host == "" {
			l.problem("OIDC_ISSUER %q isn't an https:// URL", o.Issuer)
			ok = false
		}
	}
	if secretGiven && secret == "" {
		ok = false // already reported by secret()
	}
	if o.AdminGroup == "" {
		l.problem("OIDC_ADMIN_GROUP is required with OIDC: only members of that group get in")
		ok = false
	}
	if !ok {
		return nil
	}
	l.loginProblem = false
	return o
}

// ParseSize reads a size in bytes, with an optional KiB, MiB or GiB suffix.
func ParseSize(s string) (int64, error) {
	t := strings.TrimSpace(s)
	mult := int64(1)
	for _, u := range []struct {
		suffix string
		mult   int64
	}{{"KiB", 1 << 10}, {"MiB", 1 << 20}, {"GiB", 1 << 30}} {
		if strings.HasSuffix(t, u.suffix) {
			t, mult = strings.TrimSpace(strings.TrimSuffix(t, u.suffix)), u.mult
			break
		}
	}
	n, err := strconv.ParseInt(t, 10, 64)
	if err != nil || n < 0 || n > (1<<40)/mult {
		return 0, fmt.Errorf("%q isn't a size, such as 4MiB, 512KiB or 4194304", s)
	}
	return n * mult, nil
}
