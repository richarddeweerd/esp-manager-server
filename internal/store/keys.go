package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/richarddeweerd/esp-manager-server/internal/manifest"
)

// Public Keys. A product's uploads are checked against its key in effect: its own Public Key,
// else its group's. Changing a key that products use first needs a confirmation, since their
// devices only accept releases signed for the key they were built with. This file holds those
// rules; the admin pages and the commands only show or apply what they return.

// CleanPublicKey checks a Public Key someone pasted and returns it as stored: "" for none, else
// trimmed with one final newline. The error says, in the user's words, what's wrong.
func CleanPublicKey(pem string) (string, error) {
	pem = strings.TrimSpace(pem)
	if pem == "" {
		return "", nil
	}
	if _, err := manifest.ParsePublicKey(pem); err != nil {
		return "", badInput("The Public Key: %v", err)
	}
	return pem + "\n", nil
}

// KeyFingerprint names a Public Key for people: the first 16 hex digits of the SHA-256 of its
// PEM text without whitespace, in groups of four. "" for none.
func KeyFingerprint(pem string) string {
	if pem == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(strings.Join(strings.Fields(pem), "")))
	h := hex.EncodeToString(sum[:8])
	return h[0:4] + " " + h[4:8] + " " + h[8:12] + " " + h[12:16]
}

// KeyInEffect is the Public Key a product's uploads are checked against: its own, else its
// group's. PEM is "" when it has neither.
type KeyInEffect struct {
	PEM string
	// Group names the group the key comes from; "" for the product's own key or none.
	Group string
	// Fallback is the group's Public Key, which the product would use without its own; "" when
	// it's in no group or the group has none.
	Fallback string
}

// KeyInEffect returns the Public Key product's uploads are checked against.
func (p *Product) KeyInEffect(ctx context.Context, db *sql.DB) (KeyInEffect, error) {
	return keyInEffect(ctx, db, p.PublicKeyPEM, p.GroupID)
}

// keyInEffect is the key in effect for a product with its own key ownKey ("" for none) in the
// group groupID (0 for none).
func keyInEffect(ctx context.Context, q queryer, ownKey string, groupID int64) (KeyInEffect, error) {
	var k KeyInEffect
	if groupID != 0 {
		var name, pem string
		err := q.QueryRowContext(ctx, `SELECT name, public_key_pem FROM product_groups WHERE id = ?`, groupID).Scan(&name, &pem)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return KeyInEffect{}, err
		}
		if pem != "" {
			k = KeyInEffect{PEM: pem, Group: name, Fallback: pem}
		}
	}
	if ownKey != "" {
		k.PEM, k.Group = ownKey, ""
	}
	return k, nil
}

// KeyChange is what changing a Public Key does to the products it applies to.
type KeyChange struct {
	// Old and New are the key in effect before and after: for a group's key, the group's key.
	Old, New KeyInEffect
	// Products are, by name, the products whose key in effect changes.
	Products []string
	// Applied is false when the change waits for a confirmation, or when the stored key was the
	// same already.
	Applied bool
}

// NeedsConfirmation reports whether the change replaces or removes a key that products use.
// Setting a key where none was in effect needs none.
func (c KeyChange) NeedsConfirmation() bool {
	return c.Old.PEM != "" && c.Old.PEM != c.New.PEM && len(c.Products) > 0
}

// Unchanged reports whether nothing changes for any product.
func (c KeyChange) Unchanged() bool { return c.Old.PEM == c.New.PEM }

// ChangeGroupKey sets, changes or (with "") clears a group's Public Key. Products in the group
// without their own key use it from then on; releases already published stay. A change that needs
// a confirmation is only applied when confirmed is true; otherwise the returned KeyChange says
// what it would do. A bad key is a *BadInput, an unknown group ErrNotFound.
func ChangeGroupKey(ctx context.Context, db *sql.DB, groupID int64, publicKeyPEM string, confirmed bool, actor string) (KeyChange, error) {
	publicKeyPEM, err := CleanPublicKey(publicKeyPEM)
	if err != nil {
		return KeyChange{}, err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return KeyChange{}, err
	}
	defer tx.Rollback()
	var name, old string
	err = tx.QueryRowContext(ctx, `SELECT name, public_key_pem FROM product_groups WHERE id = ?`, groupID).Scan(&name, &old)
	if errors.Is(err, sql.ErrNoRows) {
		return KeyChange{}, ErrNotFound
	}
	if err != nil {
		return KeyChange{}, err
	}
	c := KeyChange{Old: groupKey(name, old), New: groupKey(name, publicKeyPEM)}
	if c.Unchanged() {
		return c, nil
	}
	if c.Products, err = groupKeyUsers(ctx, tx, groupID); err != nil {
		return KeyChange{}, err
	}
	if c.NeedsConfirmation() && !confirmed {
		return c, nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE product_groups SET public_key_pem = ? WHERE id = ?`, publicKeyPEM, groupID); err != nil {
		return KeyChange{}, err
	}
	if err := audit(ctx, tx, actor, "set-group-key", "", keyChangeDetail(map[string]any{"group": name}, old, publicKeyPEM)); err != nil {
		return KeyChange{}, err
	}
	c.Applied = true
	return c, tx.Commit()
}

func groupKey(group, pem string) KeyInEffect {
	if pem == "" {
		return KeyInEffect{}
	}
	return KeyInEffect{PEM: pem, Group: group, Fallback: pem}
}

// ChangeProductKey sets, changes or (with "") clears a product's own Public Key; without one it
// uses its group's. Releases already published stay. A change that needs a confirmation is only
// applied when confirmed is true; otherwise the returned KeyChange says what it would do. A bad
// key is a *BadInput.
func ChangeProductKey(ctx context.Context, db *sql.DB, product *Product, publicKeyPEM string, confirmed bool, actor string) (KeyChange, error) {
	publicKeyPEM, err := CleanPublicKey(publicKeyPEM)
	if err != nil {
		return KeyChange{}, err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return KeyChange{}, err
	}
	defer tx.Rollback()
	var c KeyChange
	if c.Old, err = keyInEffect(ctx, tx, product.PublicKeyPEM, product.GroupID); err != nil {
		return KeyChange{}, err
	}
	if c.New, err = keyInEffect(ctx, tx, publicKeyPEM, product.GroupID); err != nil {
		return KeyChange{}, err
	}
	if publicKeyPEM == product.PublicKeyPEM {
		return c, nil
	}
	if !c.Unchanged() {
		c.Products = []string{product.Name}
	}
	if c.NeedsConfirmation() && !confirmed {
		return c, nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE products SET public_key_pem = ? WHERE id = ?`, publicKeyPEM, product.ID); err != nil {
		return KeyChange{}, err
	}
	if err := audit(ctx, tx, actor, "set-public-key", product.Name, keyChangeDetail(map[string]any{}, product.PublicKeyPEM, publicKeyPEM)); err != nil {
		return KeyChange{}, err
	}
	if err := tx.Commit(); err != nil {
		return KeyChange{}, err
	}
	product.PublicKeyPEM = publicKeyPEM
	c.Applied = true
	return c, nil
}

// keyChangeDetail adds the fingerprints of a key change to an audit entry's details.
func keyChangeDetail(detail map[string]any, old, new string) map[string]any {
	detail["key"] = "none"
	if new != "" {
		detail["key"] = KeyFingerprint(new)
	}
	if old != "" {
		detail["was"] = KeyFingerprint(old)
	}
	return detail
}

// groupKeyUsers returns, by name, the products in a group that have no Public Key of their own:
// the ones a change of the group's key applies to.
func groupKeyUsers(ctx context.Context, tx *sql.Tx, groupID int64) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT name FROM products WHERE group_id = ? AND public_key_pem = '' ORDER BY name`, groupID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		out = append(out, name)
	}
	return out, rows.Err()
}

// keptGroupKey returns the key a product keeps as its own when it moves from its group to the
// group newGroupID (0 for none): its old group's key when it had none of its own, else "".
func keptGroupKey(ctx context.Context, q queryer, p *Product, newGroupID int64) (string, error) {
	if p.PublicKeyPEM != "" || p.GroupID == 0 || p.GroupID == newGroupID {
		return "", nil
	}
	k, err := keyInEffect(ctx, q, "", p.GroupID)
	return k.PEM, err
}
