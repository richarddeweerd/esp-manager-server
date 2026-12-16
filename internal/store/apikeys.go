package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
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

// APIKey is an upload key for one product or for every product in one group, optionally limited
// to some channels.
type APIKey struct {
	ID string
	// ProductID and Product name the key's product; 0 and "" for a group key.
	ProductID int64
	Product   string
	// GroupID and Group name the key's group; 0 and "" for a product key.
	GroupID int64
	Group   string
	// Channels the key may upload to; empty for all of them.
	Channels []string
	Name     string
}

// Covers reports whether the key may upload to product: its own product, or for a group key any
// product in the group now.
func (k *APIKey) Covers(product *Product) bool {
	if k.GroupID != 0 {
		return product.GroupID == k.GroupID
	}
	return product.ID == k.ProductID
}

// Allows reports whether the key may upload to channel.
func (k *APIKey) Allows(channel string) bool {
	return len(k.Channels) == 0 || slices.Contains(k.Channels, channel)
}

// Actor is how the audit log names the key.
func (k *APIKey) Actor() string { return "key " + k.ID + " (" + k.Name + ")" }

// CreateAPIKey makes a key for product and returns it; it can't be shown again.
func CreateAPIKey(ctx context.Context, db *sql.DB, product *Product, name string, channels []string,
	createdBy string) (key string, id string, err error) {
	return createKey(ctx, db, product.ID, nil, product.Name, map[string]any{}, name, channels, createdBy)
}

// CreateGroupAPIKey makes a key for every product in group, those added later included, and
// returns it; it can't be shown again.
func CreateGroupAPIKey(ctx context.Context, db *sql.DB, group *Group, name string, channels []string,
	createdBy string) (key string, id string, err error) {
	return createKey(ctx, db, nil, group.ID, "", map[string]any{"group": group.Name}, name, channels, createdBy)
}

func createKey(ctx context.Context, db *sql.DB, productID, groupID any, auditProduct string, detail map[string]any,
	name string, channels []string, createdBy string) (key string, id string, err error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 64 {
		return "", "", errors.New("the key's name must be 1–64 characters")
	}
	for _, c := range channels {
		if !ValidChannel(c) {
			return "", "", fmt.Errorf("channel %q must be 1–32 of A–Z, a–z, 0–9, _ and -", c)
		}
	}
	raw := make([]byte, 6+32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	id, secret := hex.EncodeToString(raw[:6]), hex.EncodeToString(raw[6:])
	sum := sha256.Sum256([]byte(secret))
	var channelList any
	if len(channels) > 0 {
		channelList = strings.Join(channels, ",")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO api_keys
		(id, secret_sha256, product_id, group_id, channels, name, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		id, hex.EncodeToString(sum[:]), productID, groupID, channelList, name, createdBy, time.Now().Unix()); err != nil {
		return "", "", err
	}
	detail["key"], detail["name"] = id, name
	if len(channels) > 0 {
		detail["channels"] = channels
	}
	if err := Audit(ctx, db, createdBy, "create-key", auditProduct, detail); err != nil {
		return "", "", err
	}
	return keyPrefix + id + "_" + secret, id, nil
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
	k.ProductID, k.Product, k.GroupID, k.Group = productID.Int64, product.String, groupID.Int64, group.String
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

// RevokeAPIKey stops a key from working; it stays listed.
func RevokeAPIKey(ctx context.Context, db *sql.DB, id, revokedBy string) error {
	var product, group sql.NullString
	err := db.QueryRowContext(ctx, `SELECT p.name, g.name
		FROM api_keys k LEFT JOIN products p ON p.id = k.product_id LEFT JOIN product_groups g ON g.id = k.group_id
		WHERE k.id = ? AND k.revoked_at IS NULL`, id).Scan(&product, &group)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `UPDATE api_keys SET revoked_at = ? WHERE id = ?`, time.Now().Unix(), id); err != nil {
		return err
	}
	detail := map[string]any{"key": id}
	if group.Valid {
		detail["group"] = group.String
	}
	return Audit(ctx, db, revokedBy, "revoke-key", product.String, detail)
}
