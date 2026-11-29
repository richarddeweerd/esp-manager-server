// Package password hashes and checks the break-glass account's password with argon2id, in the
// PHC string format that the reference implementation and most tools write:
//
//	$argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>
//
// with the salt and hash in unpadded standard base64.
package password

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

// The parameters Hash uses: the second recommended option of RFC 9106, section 4.
const (
	memoryKiB = 64 * 1024
	passes    = 3
	lanes     = 4
	saltLen   = 16
	keyLen    = 32
)

// Limits for hashes read from the configuration, so that a mistyped hash can't make every login
// attempt use gigabytes of memory or minutes of CPU.
const (
	maxMemoryKiB = 1024 * 1024
	maxPasses    = 16
	maxLanes     = 16
)

// Hash is a parsed argon2id hash.
type Hash struct {
	memory  uint32
	passes  uint32
	lanes   uint8
	salt    []byte
	key     []byte
	encoded string
}

// New hashes password with a random salt.
func New(password string) (*Hash, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("reading random salt: %w", err)
	}
	key := argon2.IDKey([]byte(password), salt, passes, memoryKiB, lanes, keyLen)
	h := &Hash{memory: memoryKiB, passes: passes, lanes: lanes, salt: salt, key: key}
	h.encoded = fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, h.memory,
		h.passes, h.lanes, b64.EncodeToString(salt), b64.EncodeToString(key))
	return h, nil
}

var b64 = base64.RawStdEncoding

// Parse reads an argon2id hash in PHC format.
func Parse(encoded string) (*Hash, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" {
		return nil, errors.New("not an argon2id hash in PHC format ($argon2id$v=19$m=…,t=…,p=…$salt$hash)")
	}
	if parts[1] != "argon2id" {
		return nil, fmt.Errorf("the algorithm is %q, not argon2id", parts[1])
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return nil, fmt.Errorf("unsupported argon2 version %q (want v=%d)", parts[2], argon2.Version)
	}
	h := &Hash{encoded: encoded}
	var memory, passes, lanes uint64
	if n, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &passes, &lanes); err != nil || n != 3 {
		return nil, fmt.Errorf("can't read the parameters %q (want m=…,t=…,p=…)", parts[3])
	}
	switch {
	case memory < 8*lanes || memory > maxMemoryKiB:
		return nil, fmt.Errorf("memory m=%d is outside 8·p to %d KiB", memory, maxMemoryKiB)
	case passes < 1 || passes > maxPasses:
		return nil, fmt.Errorf("passes t=%d is outside 1 to %d", passes, maxPasses)
	case lanes < 1 || lanes > maxLanes:
		return nil, fmt.Errorf("parallelism p=%d is outside 1 to %d", lanes, maxLanes)
	}
	h.memory, h.passes, h.lanes = uint32(memory), uint32(passes), uint8(lanes)
	var err error
	if h.salt, err = b64.DecodeString(parts[4]); err != nil || len(h.salt) < 8 {
		return nil, errors.New("the salt isn't unpadded base64 of at least 8 bytes")
	}
	if h.key, err = b64.DecodeString(parts[5]); err != nil || len(h.key) < 16 {
		return nil, errors.New("the hash isn't unpadded base64 of at least 16 bytes")
	}
	return h, nil
}

// Matches reports whether password is the one that was hashed, in constant time.
func (h *Hash) Matches(password string) bool {
	key := argon2.IDKey([]byte(password), h.salt, h.passes, h.memory, h.lanes, uint32(len(h.key)))
	return subtle.ConstantTimeCompare(key, h.key) == 1
}

// String returns the hash in PHC format.
func (h *Hash) String() string { return h.encoded }
