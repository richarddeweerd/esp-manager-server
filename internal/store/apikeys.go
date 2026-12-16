package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"
)

// API keys look like espms_<id>_<secret>: 12 hex digits of ID, which is stored, and 64 of secret
// (256 random bits), of which only the SHA-256 is stored.
const keyPrefix = "espms_"

var keyFormat = regexp.MustCompile(`^espms_([0-9a-f]{12})_([0-9a-f]{64})$`)

// ErrBadKey is returned for a key that's malformed, unknown, revoked or wrong.
var ErrBadKey = errors.New("invalid API key")

// ErrRevoked is returned when revoking a key that was revoked already.
var ErrRevoked = errors.New("revoked already")

// KeyOwner is what an API key uploads to: one product, or every product in one group at the
// time of the upload.
type KeyOwner struct {
	// ProductID and Product name the key's product; 0 and "" for a group key.
	ProductID int64
	Product   string
	// GroupID and Group name the key's group; 0 and "" for a product key.
	GroupID int64
	Group   string
}

// ProductKeys is the owner of a product's own keys.
func ProductKeys(p *Product) KeyOwner { return KeyOwner{ProductID: p.ID, Product: p.Name} }

// GroupKeys is the owner of a group's keys.
func GroupKeys(g *Group) KeyOwner { return KeyOwner{GroupID: g.ID, Group: g.Name} }

// Covers reports whether the owner's keys may upload to product: its own product, or for a group
// any product in the group now.
func (o KeyOwner) Covers(product *Product) bool {
	if o.GroupID != 0 {
		return product.GroupID == o.GroupID
	}
	return product.ID == o.ProductID
}

// Describe says, for people, what the owner's keys upload to.
func (o KeyOwner) Describe() string {
	if o.GroupID != 0 {
		return "the products in group " + o.Group
	}
	return o.Product
}

// column and id are the api_keys column naming the owner, and its value.
func (o KeyOwner) column() (string, int64) {
	if o.GroupID != 0 {
		return "group_id", o.GroupID
	}
	return "product_id", o.ProductID
}

// APIKey is an upload key, as an upload presents it, optionally limited to some channels.
type APIKey struct {
	ID string
	KeyOwner
	// Channels the key may upload to; empty for all of them.
	Channels []string
	Name     string
}

// Allows reports whether the key may upload to channel.
func (k *APIKey) Allows(channel string) bool {
	return len(k.Channels) == 0 || slices.Contains(k.Channels, channel)
}

// Actor is how the audit log names the key.
func (k *APIKey) Actor() string { return "key " + k.ID + " (" + k.Name + ")" }

// APIKeyInfo is an API key as the key list shows it; the secret is never kept.
type APIKeyInfo struct {
	ID         string
	Name       string
	Channels   []string
	CreatedBy  string
	CreatedAt  time.Time
	LastUsedAt *time.Time
	RevokedAt  *time.Time
}

// CreateAPIKey makes a key for owner and returns it; it can't be shown again. channels is a
// comma-separated list of the channels it may upload to, "" for all. A bad name or channel is
// a *BadInput.
func CreateAPIKey(ctx context.Context, db *sql.DB, owner KeyOwner, name, channels, actor string) (key string, info APIKeyInfo, err error) {
	info = APIKeyInfo{Name: strings.TrimSpace(name), CreatedBy: actor, CreatedAt: time.Unix(time.Now().Unix(), 0)}
	if info.Name == "" || len(info.Name) > 64 {
		return "", APIKeyInfo{}, badInput("The key's name must be 1–64 characters.")
	}
	for _, c := range strings.Split(channels, ",") {
		if c = strings.TrimSpace(c); c == "" {
			continue
		} else if !ValidChannel(c) {
			return "", APIKeyInfo{}, badInput("Channel %q must be 1–32 of A–Z, a–z, 0–9, _ and -.", c)
		}
		info.Channels = append(info.Channels, c)
	}
	raw := make([]byte, 6+32)
	if _, err := rand.Read(raw); err != nil {
		return "", APIKeyInfo{}, err
	}
	secret := hex.EncodeToString(raw[6:])
	info.ID = hex.EncodeToString(raw[:6])
	sum := sha256.Sum256([]byte(secret))
	var channelList, productID, groupID any
	if len(info.Channels) > 0 {
		channelList = strings.Join(info.Channels, ",")
	}
	detail := map[string]any{"key": info.ID, "name": info.Name}
	if owner.GroupID != 0 {
		groupID, detail["group"] = owner.GroupID, owner.Group
	} else {
		productID = owner.ProductID
	}
	if len(info.Channels) > 0 {
		detail["channels"] = info.Channels
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return "", APIKeyInfo{}, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO api_keys
		(id, secret_sha256, product_id, group_id, channels, name, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		info.ID, hex.EncodeToString(sum[:]), productID, groupID, channelList, info.Name, actor, info.CreatedAt.Unix()); err != nil {
		return "", APIKeyInfo{}, err
	}
	if err := audit(ctx, tx, actor, "create-key", owner.Product, detail); err != nil {
		return "", APIKeyInfo{}, err
	}
	if err := tx.Commit(); err != nil {
		return "", APIKeyInfo{}, err
	}
	return keyPrefix + info.ID + "_" + secret, info, nil
}

// ListAPIKeys returns owner's keys, newest first, revoked ones included. A product's list holds
// only its own keys, not its group's.
func ListAPIKeys(ctx context.Context, db *sql.DB, owner KeyOwner) ([]APIKeyInfo, error) {
	column, id := owner.column()
	rows, err := db.QueryContext(ctx, `SELECT id, name, channels, created_by, created_at, last_used_at, revoked_at
		FROM api_keys WHERE `+column+` = ? ORDER BY created_at DESC, id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []APIKeyInfo
	for rows.Next() {
		var k APIKeyInfo
		var channels sql.NullString
		var created int64
		var used, revoked sql.NullInt64
		if err := rows.Scan(&k.ID, &k.Name, &channels, &k.CreatedBy, &created, &used, &revoked); err != nil {
			return nil, err
		}
		k.CreatedAt = time.Unix(created, 0)
		if channels.Valid && channels.String != "" {
			k.Channels = strings.Split(channels.String, ",")
		}
		if used.Valid {
			t := time.Unix(used.Int64, 0)
			k.LastUsedAt = &t
		}
		if revoked.Valid {
			t := time.Unix(revoked.Int64, 0)
			k.RevokedAt = &t
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// AuthenticateAPIKey returns the key for token and records that it was used, or ErrBadKey.
func AuthenticateAPIKey(ctx context.Context, db *sql.DB, token string) (*APIKey, error) {
	m := keyFormat.FindStringSubmatch(token)
	if m == nil {
		return nil, ErrBadKey
	}
	k := &APIKey{ID: m[1]}
	var stored string
	var channels, product, group sql.NullString
	var productID, groupID sql.NullInt64
	err := db.QueryRowContext(ctx, `
		SELECT k.secret_sha256, k.product_id, p.name, k.group_id, g.name, k.channels, k.name
		FROM api_keys k LEFT JOIN products p ON p.id = k.product_id LEFT JOIN product_groups g ON g.id = k.group_id
		WHERE k.id = ? AND k.revoked_at IS NULL`, k.ID).Scan(&stored, &productID, &product, &groupID, &group, &channels, &k.Name)
	k.KeyOwner = KeyOwner{ProductID: productID.Int64, Product: product.String, GroupID: groupID.Int64, Group: group.String}
	if errors.Is(err, sql.ErrNoRows) {
		// Hash anyway, so an unknown ID takes as long as a wrong secret.
		sha256.Sum256([]byte(m[2]))
		return nil, ErrBadKey
	}
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(m[2]))
	want, err := hex.DecodeString(stored)
	if err != nil || subtle.ConstantTimeCompare(sum[:], want) != 1 {
		return nil, ErrBadKey
	}
	if channels.Valid && channels.String != "" {
		k.Channels = strings.Split(channels.String, ",")
	}
	if _, err := db.ExecContext(ctx, `UPDATE api_keys SET last_used_at = ? WHERE id = ?`, time.Now().Unix(), k.ID); err != nil {
		return nil, err
	}
	return k, nil
}

// APIKeyID returns the ID of a whole key, or key itself when it's only the ID.
func APIKeyID(key string) string {
	id, _, _ := strings.Cut(strings.TrimPrefix(strings.TrimSpace(key), keyPrefix), "_")
	return id
}

// RevokeAPIKey stops a key from working; it stays listed. key is the key's ID or the whole key.
// With an owner, only that owner's keys are found. An unknown key is ErrNotFound, one revoked
// before ErrRevoked.
func RevokeAPIKey(ctx context.Context, db *sql.DB, owner *KeyOwner, key, actor string) error {
	id := APIKeyID(key)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var k KeyOwner
	var productID, groupID, revoked sql.NullInt64
	var product, group sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT k.product_id, p.name, k.group_id, g.name, k.revoked_at
		FROM api_keys k LEFT JOIN products p ON p.id = k.product_id LEFT JOIN product_groups g ON g.id = k.group_id
		WHERE k.id = ?`, id).Scan(&productID, &product, &groupID, &group, &revoked)
	k = KeyOwner{ProductID: productID.Int64, Product: product.String, GroupID: groupID.Int64, Group: group.String}
	if errors.Is(err, sql.ErrNoRows) || (err == nil && owner != nil && (k.ProductID != owner.ProductID || k.GroupID != owner.GroupID)) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if revoked.Valid {
		return ErrRevoked
	}
	if _, err := tx.ExecContext(ctx, `UPDATE api_keys SET revoked_at = ? WHERE id = ?`, time.Now().Unix(), id); err != nil {
		return err
	}
	detail := map[string]any{"key": id}
	if k.GroupID != 0 {
		detail["group"] = k.Group
	}
	if err := audit(ctx, tx, actor, "revoke-key", k.Product, detail); err != nil {
		return err
	}
	return tx.Commit()
}
