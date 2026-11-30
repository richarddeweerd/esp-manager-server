// Package manifest reads Manifests the way an EspManager device does, and builds the Signed
// Statement their manifestSignature signs.
//
// The device's parser is small and has its own rules: it cuts notes to 1024 bytes before signing,
// decodes \u escapes one UTF-16 unit at a time, lower-cases sha256 and lets a repeated key win.
// Parse follows those rules exactly, so the statement built here is the one the device builds;
// Check then refuses anything where a device and another JSON reader could disagree, so a
// Manifest the server accepts means the same thing everywhere.
package manifest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Limits from EspManager's Manifest.
const (
	MaxSize           = 4096
	MaxNotes          = 1024
	MaxDowngradeFrom  = 8
	statementVersion1 = "espmgr-manifest-v1"
)

// Manifest holds the fields a device reads.
type Manifest struct {
	Version           string
	URL               string
	Size              uint64
	SHA256            string // lower case, as the device keeps it
	Signature         string // the legacy image signature, for devices on 0.6.0
	ManifestSignature string
	MinimumVersion    string
	DowngradeFrom     string
	Notes             string

	// What Parse saw that the device lets pass but Check refuses.
	duplicateKeys []string
	surrogates    bool
	longNotes     bool
}

// Parse reads a Manifest as EspManager's Manifest::parse does: one JSON object with at least
// version, url, size above 0 and a 64-digit hex sha256, at most 4096 bytes. Unknown keys are
// skipped. Versions aren't checked here.
func Parse(text []byte) (*Manifest, error) {
	if len(text) > MaxSize {
		return nil, fmt.Errorf("the Manifest is %d bytes; devices read at most %d", len(text), MaxSize)
	}
	r := &reader{text: text}
	if !r.take('{') {
		return nil, errors.New("not a JSON object")
	}
	m := &Manifest{}
	haveSize := false
	seen := map[string]bool{}
	if !r.take('}') {
		for {
			key, ok := r.string()
			if !ok || !r.take(':') {
				return nil, fmt.Errorf("can't read a key at byte %d", r.pos)
			}
			if seen[key] {
				m.duplicateKeys = append(m.duplicateKeys, key)
			}
			seen[key] = true
			var field *string
			switch key {
			case "version":
				field = &m.Version
			case "url":
				field = &m.URL
			case "sha256":
				field = &m.SHA256
			case "signature":
				field = &m.Signature
			case "manifestSignature":
				field = &m.ManifestSignature
			case "minimumVersion":
				field = &m.MinimumVersion
			case "downgradeFrom":
				field = &m.DowngradeFrom
			case "notes":
				field = &m.Notes
			}
			switch {
			case field != nil:
				v, ok := r.string()
				if !ok {
					return nil, fmt.Errorf("%s must be a string", key)
				}
				*field = v
			case key == "size":
				v, ok := r.integer()
				if !ok {
					return nil, errors.New("size must be a whole number of bytes, at most 15 digits")
				}
				m.Size, haveSize = v, true
			default:
				if !r.skipValue(0) {
					return nil, fmt.Errorf("can't read the value of %q", key)
				}
			}
			if r.take('}') {
				break
			}
			if !r.take(',') {
				return nil, fmt.Errorf("expected , or } at byte %d", r.pos)
			}
		}
	}
	if !r.atEnd() {
		return nil, errors.New("there's more after the JSON object")
	}
	m.surrogates = r.surrogates
	switch {
	case m.Version == "":
		return nil, errors.New("version is missing")
	case m.URL == "":
		return nil, errors.New("url is missing")
	case !haveSize || m.Size == 0:
		return nil, errors.New("size is missing or 0")
	}
	sha, ok := lowerHex64(m.SHA256)
	if !ok {
		return nil, errors.New("sha256 must be 64 hex digits")
	}
	m.SHA256 = sha
	if len(m.Notes) > MaxNotes {
		m.longNotes = true
		m.Notes = cutUTF8(m.Notes, MaxNotes)
	}
	return m, nil
}

// Check refuses what a device would read differently from other JSON readers, or reads at all
// only by luck: repeated keys, invalid UTF-8, \u escapes of characters outside the BMP (which the
// device doesn't combine), notes over 1024 bytes (which it cuts before checking the signature),
// and versions that aren't SemVer. raw is the Manifest's text.
func (m *Manifest) Check(raw []byte) error {
	switch {
	case len(m.duplicateKeys) > 0:
		return fmt.Errorf("%s appears more than once", strings.Join(m.duplicateKeys, ", "))
	case !utf8.Valid(raw):
		return errors.New("the Manifest isn't valid UTF-8")
	case m.surrogates:
		return errors.New(`a \u escape names half of a character outside the BMP; write such characters as UTF-8`)
	case m.longNotes:
		return fmt.Errorf("notes are over %d bytes, and devices cut them before checking the signature", MaxNotes)
	case !json.Valid(raw):
		return errors.New("the Manifest isn't valid JSON")
	}
	if _, err := ParseSemVer(m.Version); err != nil {
		return fmt.Errorf("version: %w", err)
	}
	if m.MinimumVersion != "" {
		if _, err := ParseSemVer(m.MinimumVersion); err != nil {
			return fmt.Errorf("minimumVersion: %w", err)
		}
	}
	if _, err := m.DowngradeVersions(); err != nil {
		return err
	}
	return nil
}

// DowngradeVersions returns the versions downgradeFrom names, each SemVer and newer than
// version, at most 8, as EspManager's downgradeVersions() reads them (no spaces).
func (m *Manifest) DowngradeVersions() ([]SemVer, error) {
	if m.DowngradeFrom == "" {
		return nil, nil
	}
	parts := strings.Split(m.DowngradeFrom, ",")
	if len(parts) > MaxDowngradeFrom {
		return nil, fmt.Errorf("downgradeFrom names %d versions; devices read at most %d", len(parts), MaxDowngradeFrom)
	}
	version, err := ParseSemVer(m.Version)
	if err != nil {
		return nil, fmt.Errorf("version: %w", err)
	}
	var out []SemVer
	for _, p := range parts {
		v, err := ParseSemVer(p)
		if err != nil {
			return nil, fmt.Errorf("downgradeFrom: %q: %w (versions are separated by commas, no spaces)", p, err)
		}
		if Compare(v, version) <= 0 {
			return nil, fmt.Errorf("downgradeFrom: %s isn't newer than version %s", p, m.Version)
		}
		out = append(out, v)
	}
	return out, nil
}

// Statement is the Signed Statement for channel: what manifestSignature signs, exactly as
// EspManager's signedStatement() and sign-firmware.py write it.
func (m *Manifest) Statement(channel string) []byte {
	var b bytes.Buffer
	b.WriteString(statementVersion1 + "\n")
	b.WriteString("version:" + m.Version + "\n")
	b.WriteString("size:" + strconv.FormatUint(m.Size, 10) + "\n")
	b.WriteString("sha256:" + m.SHA256 + "\n")
	b.WriteString("channel:" + channel + "\n")
	b.WriteString("minimumVersion:" + m.MinimumVersion + "\n")
	b.WriteString("downgradeFrom:" + m.DowngradeFrom + "\n")
	b.WriteString("notes:" + strconv.Itoa(len(m.Notes)) + "\n")
	b.WriteString(m.Notes + "\n")
	return b.Bytes()
}

func lowerHex64(s string) (string, bool) {
	if len(s) != 64 {
		return "", false
	}
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'F' {
			b[i] = c - 'A' + 'a'
		} else if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return "", false
		}
	}
	return string(b), true
}

// cutUTF8 cuts s to at most max bytes without splitting a UTF-8 sequence, as the device does.
func cutUTF8(s string, max int) string {
	if len(s) <= max {
		return s
	}
	end := max
	for end > 0 && s[end]&0xc0 == 0x80 {
		end--
	}
	return s[:end]
}

// reader is EspManager's JSON reader.
type reader struct {
	text       []byte
	pos        int
	surrogates bool
}

func (r *reader) skipSpace() {
	for r.pos < len(r.text) {
		switch r.text[r.pos] {
		case ' ', '\t', '\n', '\r':
			r.pos++
		default:
			return
		}
	}
}

func (r *reader) take(c byte) bool {
	r.skipSpace()
	if r.pos < len(r.text) && r.text[r.pos] == c {
		r.pos++
		return true
	}
	return false
}

func (r *reader) peek() byte {
	r.skipSpace()
	if r.pos < len(r.text) {
		return r.text[r.pos]
	}
	return 0
}

func (r *reader) atEnd() bool {
	r.skipSpace()
	return r.pos >= len(r.text)
}

func (r *reader) string() (string, bool) {
	if !r.take('"') {
		return "", false
	}
	var out []byte
	for r.pos < len(r.text) {
		c := r.text[r.pos]
		r.pos++
		if c == '"' {
			return string(out), true
		}
		if c < 0x20 {
			return "", false
		}
		if c != '\\' {
			out = append(out, c)
			continue
		}
		if r.pos >= len(r.text) {
			return "", false
		}
		e := r.text[r.pos]
		r.pos++
		switch e {
		case '"', '\\', '/':
			out = append(out, e)
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'u':
			code, ok := r.hex4()
			if !ok {
				return "", false
			}
			if code >= 0xd800 && code <= 0xdfff {
				r.surrogates = true
			}
			out = appendUTF8(out, code)
		default:
			return "", false
		}
	}
	return "", false
}

func (r *reader) hex4() (uint32, bool) {
	if r.pos+4 > len(r.text) {
		return 0, false
	}
	var code uint32
	for i := 0; i < 4; i++ {
		h := r.text[r.pos]
		r.pos++
		code <<= 4
		switch {
		case h >= '0' && h <= '9':
			code |= uint32(h - '0')
		case h >= 'a' && h <= 'f':
			code |= uint32(h - 'a' + 10)
		case h >= 'A' && h <= 'F':
			code |= uint32(h - 'A' + 10)
		default:
			return 0, false
		}
	}
	return code, true
}

// appendUTF8 encodes one UTF-16 unit as the device does: surrogates are encoded on their own.
func appendUTF8(out []byte, code uint32) []byte {
	switch {
	case code < 0x80:
		return append(out, byte(code))
	case code < 0x800:
		return append(out, byte(0xc0|code>>6), byte(0x80|code&0x3f))
	default:
		return append(out, byte(0xe0|code>>12), byte(0x80|(code>>6)&0x3f), byte(0x80|code&0x3f))
	}
}

// integer reads a non-negative integer of at most 15 digits.
func (r *reader) integer() (uint64, bool) {
	r.skipSpace()
	start := r.pos
	var v uint64
	for r.pos < len(r.text) && r.text[r.pos] >= '0' && r.text[r.pos] <= '9' {
		if r.pos-start >= 15 {
			return 0, false
		}
		v = v*10 + uint64(r.text[r.pos]-'0')
		r.pos++
	}
	return v, r.pos > start
}

func (r *reader) skipValue(depth int) bool {
	if depth > 8 {
		return false
	}
	c := r.peek()
	if c == '"' {
		_, ok := r.string()
		return ok
	}
	if c == '{' || c == '[' {
		closing := byte('}')
		if c == '[' {
			closing = ']'
		}
		r.pos++
		if r.take(closing) {
			return true
		}
		for {
			if c == '{' {
				if _, ok := r.string(); !ok || !r.take(':') {
					return false
				}
			}
			if !r.skipValue(depth + 1) {
				return false
			}
			if r.take(closing) {
				return true
			}
			if !r.take(',') {
				return false
			}
		}
	}
	start := r.pos
	for r.pos < len(r.text) {
		d := r.text[r.pos]
		if !(d >= '0' && d <= '9' || d >= 'a' && d <= 'z' || d == '-' || d == '+' || d == '.' || d == 'E') {
			break
		}
		r.pos++
	}
	word := string(r.text[start:r.pos])
	if word == "" {
		return false
	}
	if word == "true" || word == "false" || word == "null" {
		return true
	}
	return word[0] == '-' || word[0] >= '0' && word[0] <= '9'
}

// ParsePublicKey reads a product's Public Key: an ECDSA P-256 key in a PEM "PUBLIC KEY" block,
// the text sign-firmware.py new-key prints and esp.updates().setPublicKey() takes.
func ParsePublicKey(text string) (*ecdsa.PublicKey, error) {
	block, rest := pem.Decode([]byte(strings.TrimSpace(text)))
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, errors.New(`not a PEM "PUBLIC KEY" block`)
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, errors.New("there's more after the PEM block")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	ec, ok := key.(*ecdsa.PublicKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, errors.New("not an ECDSA P-256 key")
	}
	return ec, nil
}

// Verify reports whether signature, base64 DER as in manifestSignature, is key's signature over
// the SHA-256 of statement.
func Verify(key *ecdsa.PublicKey, statement []byte, signature string) bool {
	sig, err := base64.StdEncoding.DecodeString(signature)
	if err != nil {
		return false
	}
	digest := sha256.Sum256(statement)
	return ecdsa.VerifyASN1(key, digest[:], sig)
}
