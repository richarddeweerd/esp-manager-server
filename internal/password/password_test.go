package password

import (
	"strings"
	"testing"
)

func TestNewMatchesOnlyItsPassword(t *testing.T) {
	h, err := New("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h.String(), "$argon2id$v=19$m=65536,t=3,p=4$") {
		t.Errorf("unexpected encoding %q", h.String())
	}
	if !h.Matches("correct horse battery staple") {
		t.Error("the hashed password doesn't match")
	}
	if h.Matches("correct horse battery stapl") {
		t.Error("another password matches")
	}
}

func TestParseReadsWhatNewWrites(t *testing.T) {
	h, err := New("secret-password")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(h.String())
	if err != nil {
		t.Fatal(err)
	}
	if !parsed.Matches("secret-password") || parsed.Matches("other") {
		t.Error("the parsed hash doesn't check like the original")
	}
}

// Written by argon2-cffi, which wraps the reference C implementation:
// hash_secret(b"password", b"somesalt", time_cost=2, memory_cost=65536, parallelism=4,
// hash_len=32, type=Type.ID), and PasswordHasher().hash("correct horse") with its defaults.
func TestParseReadsOtherImplementations(t *testing.T) {
	for encoded, pw := range map[string]string{
		"$argon2id$v=19$m=65536,t=2,p=4$c29tZXNhbHQ$GpZ3sK/oH9p7VIiV56G/64Zo/8GaUw434IimaPqxwCo":            "password",
		"$argon2id$v=19$m=65536,t=3,p=4$XPr0peC8TBXp8M+vRM1u9Q$0Dn7weU8asfxnyjw2tuLxJYvsUdfZA3QW+RYbvLIsUs": "correct horse",
	} {
		h, err := Parse(encoded)
		if err != nil {
			t.Fatal(err)
		}
		if !h.Matches(pw) || h.Matches(pw+"x") {
			t.Errorf("%s doesn't check %q correctly", encoded, pw)
		}
	}
}

func TestParseRefuses(t *testing.T) {
	salt, key := "c29tZXNhbHQ", "GpZ3sK/oH9p7VIiV56G/64Zo/8GaUw434IimaPqxwCo"
	for name, encoded := range map[string]string{
		"empty":          "",
		"plain password": "hunter2hunter2",
		"bcrypt":         "$2b$12$abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz01234",
		"argon2i":        "$argon2i$v=19$m=65536,t=2,p=4$" + salt + "$" + key,
		"old version":    "$argon2id$v=16$m=65536,t=2,p=4$" + salt + "$" + key,
		"no parameters":  "$argon2id$v=19$$" + salt + "$" + key,
		"huge memory":    "$argon2id$v=19$m=4194304,t=2,p=4$" + salt + "$" + key,
		"many passes":    "$argon2id$v=19$m=65536,t=100,p=4$" + salt + "$" + key,
		"zero lanes":     "$argon2id$v=19$m=65536,t=2,p=0$" + salt + "$" + key,
		"bad salt":       "$argon2id$v=19$m=65536,t=2,p=4$!!!$" + key,
		"short hash":     "$argon2id$v=19$m=65536,t=2,p=4$" + salt + "$AAAA",
	} {
		if _, err := Parse(encoded); err == nil {
			t.Errorf("%s: %q was accepted", name, encoded)
		}
	}
}
