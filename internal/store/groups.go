package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Limits on a group's name and description, in characters.
const (
	MaxGroupName        = 64
	MaxGroupDescription = 200
)

var (
	// ErrGroupExists is returned for a group name already in use, whatever its case.
	ErrGroupExists = errors.New("there's a group with that name already")
	// ErrGroupNotEmpty is returned when deleting a group that still has products.
	ErrGroupNotEmpty = errors.New("the group still has products")
)

// Group is a set of products, shown together in the product list: a device family, say, with a
// product per hardware revision.
type Group struct {
	ID          int64
	Name        string
	Description string
	// PublicKeyPEM is the Public Key the group's products use unless they have their own; "" for
	// none.
	PublicKeyPEM string
	CreatedAt    time.Time
}

// BadInput is a value a person typed that can't be used; its message says why, in their words.
type BadInput struct{ msg string }

func (e *BadInput) Error() string { return e.msg }

func badInput(format string, args ...any) error { return &BadInput{msg: fmt.Sprintf(format, args...)} }

// CleanGroup trims a group's name and description and reports why they can't be used, if so.
func CleanGroup(name, description string) (string, string, error) {
	name, description = strings.TrimSpace(name), strings.TrimSpace(description)
	switch {
	case name == "":
		return name, description, badInput("A group needs a name.")
	case utf8.RuneCountInString(name) > MaxGroupName:
		return name, description, badInput("A group's name has at most %d characters.", MaxGroupName)
	case utf8.RuneCountInString(description) > MaxGroupDescription:
		return name, description, badInput("A group's description has at most %d characters.", MaxGroupDescription)
	case !printable(name) || !printable(description):
		return name, description, badInput("A group's name and description can't hold control characters.")
	}
	return name, description, nil
}

func printable(s string) bool {
	return utf8.ValidString(s) && strings.IndexFunc(s, unicode.IsControl) < 0
}

// CreateGroup adds a group.
func CreateGroup(ctx context.Context, db *sql.DB, name, description, actor string) (*Group, error) {
	name, description, err := CleanGroup(name, description)
	if err != nil {
		return nil, err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if taken, err := groupNameTaken(ctx, tx, name, 0); err != nil {
		return nil, err
	} else if taken {
		return nil, ErrGroupExists
	}
	now := time.Now()
	res, err := tx.ExecContext(ctx, `INSERT INTO product_groups (name, description, created_at) VALUES (?, ?, ?)`,
		name, description, now.Unix())
	if err != nil {
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	if err := audit(ctx, tx, actor, "create-group", "", map[string]any{"group": name}); err != nil {
		return nil, err
	}
	return &Group{ID: id, Name: name, Description: description, CreatedAt: time.Unix(now.Unix(), 0)}, tx.Commit()
}

type queryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// groupNameTaken reports whether another group than except has the name, whatever its case.
func groupNameTaken(ctx context.Context, q queryer, name string, except int64) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM product_groups WHERE name = ? AND id != ?`, name, except).Scan(&n)
	return n > 0, err
}

// UpdateGroup renames a group or changes its description.
func UpdateGroup(ctx context.Context, db *sql.DB, id int64, name, description, actor string) error {
	name, description, err := CleanGroup(name, description)
	if err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var old string
	if err := tx.QueryRowContext(ctx, `SELECT name FROM product_groups WHERE id = ?`, id).Scan(&old); errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	if taken, err := groupNameTaken(ctx, tx, name, id); err != nil {
		return err
	} else if taken {
		return ErrGroupExists
	}
	if _, err := tx.ExecContext(ctx, `UPDATE product_groups SET name = ?, description = ? WHERE id = ?`,
		name, description, id); err != nil {
		return err
	}
	detail := map[string]any{"group": name}
	if old != name {
		detail["was"] = old
	}
	if err := audit(ctx, tx, actor, "update-group", "", detail); err != nil {
		return err
	}
	return tx.Commit()
}

// DeleteGroup removes a group that has no products.
func DeleteGroup(ctx context.Context, db *sql.DB, id int64, actor string) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var name string
	var products int
	err = tx.QueryRowContext(ctx, `SELECT g.name, (SELECT count(*) FROM products p WHERE p.group_id = g.id)
		FROM product_groups g WHERE g.id = ?`, id).Scan(&name, &products)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if products > 0 {
		return ErrGroupNotEmpty
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM product_groups WHERE id = ?`, id); err != nil {
		return err
	}
	if err := audit(ctx, tx, actor, "delete-group", "", map[string]any{"group": name}); err != nil {
		return err
	}
	return tx.Commit()
}

// Groups returns every group, by name.
func Groups(ctx context.Context, db *sql.DB) ([]Group, error) {
	rows, err := db.QueryContext(ctx, `SELECT id, name, description, public_key_pem, created_at FROM product_groups ORDER BY name COLLATE NOCASE`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Group
	for rows.Next() {
		var g Group
		var created int64
		if err := rows.Scan(&g.ID, &g.Name, &g.Description, &g.PublicKeyPEM, &created); err != nil {
			return nil, err
		}
		g.CreatedAt = time.Unix(created, 0)
		out = append(out, g)
	}
	return out, rows.Err()
}

// GroupByName returns the group with that name, whatever its case, or ErrNotFound.
func GroupByName(ctx context.Context, db *sql.DB, name string) (*Group, error) {
	g := &Group{}
	var created int64
	err := db.QueryRowContext(ctx, `SELECT id, name, description, public_key_pem, created_at FROM product_groups WHERE name = ?`,
		strings.TrimSpace(name)).Scan(&g.ID, &g.Name, &g.Description, &g.PublicKeyPEM, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	g.CreatedAt = time.Unix(created, 0)
	return g, err
}

// SetProductGroup puts a product in the group with id groupID, or in none for 0.
func SetProductGroup(ctx context.Context, db *sql.DB, product *Product, groupID int64, actor string) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var value any
	group := ""
	if groupID != 0 {
		if err := tx.QueryRowContext(ctx, `SELECT name FROM product_groups WHERE id = ?`, groupID).Scan(&group); errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		value = groupID
	}
	// A product that relies on its group's key keeps it when it leaves, so nothing changes for
	// the devices built with it.
	ownKey := product.PublicKeyPEM
	detail := map[string]any{"group": group}
	if ownKey == "" && product.GroupID != 0 && product.GroupID != groupID {
		var groupKey string
		err := tx.QueryRowContext(ctx, `SELECT public_key_pem FROM product_groups WHERE id = ?`, product.GroupID).Scan(&groupKey)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if groupKey != "" {
			ownKey = groupKey
			detail["keptKey"] = KeyFingerprint(groupKey)
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE products SET group_id = ?, public_key_pem = ? WHERE id = ?`,
		value, ownKey, product.ID); err != nil {
		return err
	}
	if err := audit(ctx, tx, actor, "set-group", product.Name, detail); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	product.GroupID = groupID
	product.PublicKeyPEM = ownKey
	return nil
}

// SetGroupKey sets, changes or (with "") clears a group's Public Key. Products in the group
// without their own key use it from then on; releases already published stay. The admin
// interface asks for a confirmation first when this changes a key in use (GroupKeyUsers).
func SetGroupKey(ctx context.Context, db *sql.DB, id int64, publicKeyPEM, actor string) error {
	publicKeyPEM, err := CleanPublicKey(publicKeyPEM)
	if err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var name, old string
	err = tx.QueryRowContext(ctx, `SELECT name, public_key_pem FROM product_groups WHERE id = ?`, id).Scan(&name, &old)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if old == publicKeyPEM {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE product_groups SET public_key_pem = ? WHERE id = ?`, publicKeyPEM, id); err != nil {
		return err
	}
	if err := audit(ctx, tx, actor, "set-group-key", "", keyChangeDetail(map[string]any{"group": name}, old, publicKeyPEM)); err != nil {
		return err
	}
	return tx.Commit()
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

// GroupKeyUsers returns, by name, the products in a group that have no Public Key of their own:
// the ones a change of the group's key applies to.
func GroupKeyUsers(ctx context.Context, db *sql.DB, groupID int64) ([]string, error) {
	rows, err := db.QueryContext(ctx, `SELECT name FROM products WHERE group_id = ? AND public_key_pem = '' ORDER BY name`, groupID)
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

// GroupByID returns a group, or ErrNotFound.
func GroupByID(ctx context.Context, db *sql.DB, id int64) (*Group, error) {
	g := &Group{}
	var created int64
	err := db.QueryRowContext(ctx, `SELECT id, name, description, public_key_pem, created_at FROM product_groups WHERE id = ?`,
		id).Scan(&g.ID, &g.Name, &g.Description, &g.PublicKeyPEM, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	g.CreatedAt = time.Unix(created, 0)
	return g, err
}
