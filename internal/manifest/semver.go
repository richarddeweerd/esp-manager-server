package manifest

import (
	"errors"
	"strings"
)

// SemVer is a Semantic Versioning 2.0 version, read and compared as EspManager's SemVer does.
type SemVer struct {
	Major, Minor, Patch uint64
	// PreRelease identifiers ("beta", "1"); empty for a release. Build metadata isn't kept, since
	// it doesn't count when comparing.
	PreRelease []string
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isIdentifier(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '-') {
			return false
		}
	}
	return true
}

// number is a numeric part: digits without a leading zero, fitting 64 bits.
func number(s string) (uint64, bool) {
	if !isDigits(s) || len(s) > 1 && s[0] == '0' || len(s) > 19 {
		return 0, false
	}
	var v uint64
	for i := 0; i < len(s); i++ {
		v = v*10 + uint64(s[i]-'0')
	}
	return v, true
}

var errSemVer = errors.New("not a SemVer version such as 1.4.2 or 2.0.0-beta.1 (no v, no leading zeros)")

// ParseSemVer reads a version as the device does.
func ParseSemVer(text string) (SemVer, error) {
	rest := text
	if plus := strings.IndexByte(rest, '+'); plus >= 0 {
		for _, part := range strings.Split(rest[plus+1:], ".") {
			if !isIdentifier(part) {
				return SemVer{}, errSemVer
			}
		}
		rest = rest[:plus]
	}
	var v SemVer
	if dash := strings.IndexByte(rest, '-'); dash >= 0 {
		for _, part := range strings.Split(rest[dash+1:], ".") {
			if !isIdentifier(part) || isDigits(part) && len(part) > 1 && part[0] == '0' {
				return SemVer{}, errSemVer
			}
			v.PreRelease = append(v.PreRelease, part)
		}
		rest = rest[:dash]
	}
	core := strings.Split(rest, ".")
	if len(core) != 3 {
		return SemVer{}, errSemVer
	}
	var ok1, ok2, ok3 bool
	v.Major, ok1 = number(core[0])
	v.Minor, ok2 = number(core[1])
	v.Patch, ok3 = number(core[2])
	if !ok1 || !ok2 || !ok3 {
		return SemVer{}, errSemVer
	}
	return v, nil
}

func compareIdentifiers(a, b string) int {
	an, bn := isDigits(a), isDigits(b)
	switch {
	case an && bn:
		if len(a) != len(b) {
			return cmp(len(a), len(b))
		}
		return strings.Compare(a, b)
	case an != bn:
		if an {
			return -1 // numeric identifiers come before alphanumeric ones
		}
		return 1
	}
	return strings.Compare(a, b)
}

func cmp[T int | uint64](a, b T) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// Compare is negative, zero or positive as a is older than, as new as or newer than b.
func Compare(a, b SemVer) int {
	if c := cmp(a.Major, b.Major); c != 0 {
		return c
	}
	if c := cmp(a.Minor, b.Minor); c != 0 {
		return c
	}
	if c := cmp(a.Patch, b.Patch); c != 0 {
		return c
	}
	if len(a.PreRelease) == 0 || len(b.PreRelease) == 0 {
		switch {
		case len(a.PreRelease) == 0 && len(b.PreRelease) == 0:
			return 0
		case len(a.PreRelease) == 0:
			return 1 // a release is newer than its pre-releases
		}
		return -1
	}
	for i := 0; i < len(a.PreRelease) && i < len(b.PreRelease); i++ {
		if c := compareIdentifiers(a.PreRelease[i], b.PreRelease[i]); c != 0 {
			return c
		}
	}
	return cmp(len(a.PreRelease), len(b.PreRelease))
}
