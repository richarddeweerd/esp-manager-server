package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/richarddeweerd/esp-manager-server/internal/manifest"
)

// ErrCurrent is returned when deleting a release that a channel serves.
var ErrCurrent = errors.New("the release is its channel's current release")

// ErrOffered is returned when deleting the release the public install page offers, pinned.
var ErrOffered = errors.New("the public install page offers the release")

// OfferedRelease returns the release the product's public install page offers: the pinned one,
// or its channel's current one; ErrNotFound when the channel serves nothing.
func OfferedRelease(ctx context.Context, db *sql.DB, product *Product) (*Release, error) {
	if product.Install.ReleaseID != 0 {
		return ReleaseByID(ctx, db, product.ID, product.Install.ReleaseID)
	}
	return ServedRelease(ctx, db, product.ID, product.Install.Channel)
}

// ProductSummary is a product as the product list shows it.
type ProductSummary struct {
	Name          string
	RequiresToken bool
	Channels      int
	CreatedAt     time.Time
	// GroupID is the product's group, 0 for none.
	GroupID int64
	// Fetches is the Manifest fetches in the last 30 days, today included.
	Fetches int64
}

// ListProducts returns every product, by name.
func ListProducts(ctx context.Context, db *sql.DB, now time.Time) ([]ProductSummary, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT p.name, p.device_token_sha256 IS NOT NULL, p.created_at, coalesce(p.group_id, 0),
			(SELECT count(*) FROM channels c WHERE c.product_id = p.id),
			(SELECT coalesce(sum(d.count), 0) FROM daily_counts d
				WHERE d.product_id = p.id AND d.kind = ? AND d.day >= ?)
		FROM products p ORDER BY p.name`, CountManifest, Day(now.AddDate(0, 0, -29)))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ProductSummary
	for rows.Next() {
		var p ProductSummary
		var created int64
		if err := rows.Scan(&p.Name, &p.RequiresToken, &created, &p.GroupID, &p.Channels, &p.Fetches); err != nil {
			return nil, err
		}
		p.CreatedAt = time.Unix(created, 0)
		out = append(out, p)
	}
	return out, rows.Err()
}

// Release is one release in a channel's history.
type Release struct {
	ID         int64
	Channel    string
	Version    string
	SHA256     string
	Size       int64
	Manifest   string
	UploadedBy string
	UploadedAt time.Time
	// Current is set when the release is its channel's current one.
	Current bool
	// Notes and DowngradeFrom (the versions a downgrade is offered to, as signed) come from the
	// Manifest.
	Notes         string
	DowngradeFrom string
	// FactoryChip is the chip of the factory image stored with the release's image, "" for none.
	FactoryChip string
}

// Channel is a channel's current release and history, newest upload first.
type Channel struct {
	Name      string
	Current   *Release
	ChangedAt time.Time
	History   []*Release
}

const releaseColumns = `r.id, r.channel, r.version, r.sha256, i.size, r.manifest, r.uploaded_by, r.uploaded_at,
	EXISTS (SELECT 1 FROM channels c WHERE c.current_release_id = r.id),
	coalesce((SELECT f.chip FROM factory_images f WHERE f.product_id = r.product_id AND f.app_sha256 = r.sha256), '')`

func scanRelease(scan func(...any) error) (*Release, error) {
	r := &Release{}
	var at int64
	if err := scan(&r.ID, &r.Channel, &r.Version, &r.SHA256, &r.Size, &r.Manifest, &r.UploadedBy, &at, &r.Current, &r.FactoryChip); err != nil {
		return nil, err
	}
	r.UploadedAt = time.Unix(at, 0)
	if m, err := manifest.Parse([]byte(r.Manifest)); err == nil {
		r.Notes, r.DowngradeFrom = m.Notes, m.DowngradeFrom
	}
	return r, nil
}

// Channels returns the product's channels by name, each with its history.
func Channels(ctx context.Context, db *sql.DB, productID int64) ([]*Channel, error) {
	rows, err := db.QueryContext(ctx, `SELECT `+releaseColumns+`
		FROM releases r JOIN images i ON i.product_id = r.product_id AND i.sha256 = r.sha256
		WHERE r.product_id = ? ORDER BY r.channel, r.uploaded_at DESC, r.id DESC`, productID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byName := map[string]*Channel{}
	var out []*Channel
	for rows.Next() {
		r, err := scanRelease(rows.Scan)
		if err != nil {
			return nil, err
		}
		c := byName[r.Channel]
		if c == nil {
			c = &Channel{Name: r.Channel}
			byName[r.Channel] = c
			out = append(out, c)
		}
		c.History = append(c.History, r)
		if r.Current {
			c.Current = r
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	changed, err := db.QueryContext(ctx, `SELECT name, changed_at FROM channels WHERE product_id = ?`, productID)
	if err != nil {
		return nil, err
	}
	defer changed.Close()
	for changed.Next() {
		var name string
		var at int64
		if err := changed.Scan(&name, &at); err != nil {
			return nil, err
		}
		if c := byName[name]; c != nil {
			c.ChangedAt = time.Unix(at, 0)
		}
	}
	return out, changed.Err()
}

// ReleaseByID returns one of the product's releases, or ErrNotFound.
func ReleaseByID(ctx context.Context, db *sql.DB, productID, id int64) (*Release, error) {
	r, err := scanRelease(db.QueryRowContext(ctx, `SELECT `+releaseColumns+`
		FROM releases r JOIN images i ON i.product_id = r.product_id AND i.sha256 = r.sha256
		WHERE r.product_id = ? AND r.id = ?`, productID, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return r, err
}

// ServedRelease returns the release a channel of the product serves, or ErrNotFound.
func ServedRelease(ctx context.Context, db *sql.DB, productID int64, channel string) (*Release, error) {
	r, err := scanRelease(db.QueryRowContext(ctx, `SELECT `+releaseColumns+`
		FROM channels c JOIN releases r ON r.id = c.current_release_id
		JOIN images i ON i.product_id = r.product_id AND i.sha256 = r.sha256
		WHERE c.product_id = ? AND c.name = ?`, productID, channel).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return r, err
}

// MakeCurrent makes a release from a channel's history that channel's current release again,
// and returns the version it replaced. It doesn't check versions: going back is the point.
func MakeCurrent(ctx context.Context, db *sql.DB, product *Product, id int64, actor string) (string, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var channel, version, previous string
	err = tx.QueryRowContext(ctx, `
		SELECT r.channel, r.version, cur.version FROM releases r
		JOIN channels c ON c.product_id = r.product_id AND c.name = r.channel
		JOIN releases cur ON cur.id = c.current_release_id
		WHERE r.product_id = ? AND r.id = ?`, product.ID, id).Scan(&channel, &version, &previous)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE channels SET current_release_id = ?, changed_at = ?
		WHERE product_id = ? AND name = ?`, id, time.Now().Unix(), product.ID, channel); err != nil {
		return "", err
	}
	if err := audit(ctx, tx, actor, "make-current", product.Name, map[string]any{
		"channel": channel, "version": version, "previous": previous,
	}); err != nil {
		return "", err
	}
	return previous, tx.Commit()
}

// DeleteRelease removes a release that no channel serves (ErrCurrent otherwise). When no other
// release uses its image any more, the image goes too, with its factory image: removeImage is
// called with the SHA-256 of each file after the database no longer refers to them.
func DeleteRelease(ctx context.Context, db *sql.DB, product *Product, id int64, actor string,
	removeImage func(sha string) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	r, err := scanRelease(tx.QueryRowContext(ctx, `SELECT `+releaseColumns+`
		FROM releases r JOIN images i ON i.product_id = r.product_id AND i.sha256 = r.sha256
		WHERE r.product_id = ? AND r.id = ?`, product.ID, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if r.Current {
		return ErrCurrent
	}
	// A pinned release can't go while the public page offers it; while the page is off, the page
	// goes back to following its channel.
	var pinnedOn bool
	if err := tx.QueryRowContext(ctx, `SELECT install_slug IS NOT NULL FROM products WHERE id = ? AND install_release_id = ?`,
		product.ID, id).Scan(&pinnedOn); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if pinnedOn {
		return ErrOffered
	}
	if _, err := tx.ExecContext(ctx, `UPDATE products SET install_release_id = NULL WHERE id = ? AND install_release_id = ?`,
		product.ID, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM releases WHERE id = ?`, id); err != nil {
		return err
	}
	var users int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM releases WHERE product_id = ? AND sha256 = ?`,
		product.ID, r.SHA256).Scan(&users); err != nil {
		return err
	}
	imageGone := users == 0
	var factorySHA string
	if imageGone {
		err := tx.QueryRowContext(ctx, `SELECT sha256 FROM factory_images WHERE product_id = ? AND app_sha256 = ?`,
			product.ID, r.SHA256).Scan(&factorySHA)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM factory_images WHERE product_id = ? AND app_sha256 = ?`,
			product.ID, r.SHA256); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM images WHERE product_id = ? AND sha256 = ?`, product.ID, r.SHA256); err != nil {
			return err
		}
	}
	if err := audit(ctx, tx, actor, "delete-release", product.Name, map[string]any{
		"channel": r.Channel, "version": r.Version, "sha256": r.SHA256, "image_removed": imageGone,
	}); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if !imageGone {
		return nil
	}
	if factorySHA != "" {
		if err := removeImage(factorySHA); err != nil {
			return err
		}
	}
	return removeImage(r.SHA256)
}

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

// APIKeys returns the product's own keys, newest first, revoked ones included.
func APIKeys(ctx context.Context, db *sql.DB, productID int64) ([]APIKeyInfo, error) {
	return listKeys(ctx, db, "product_id", productID)
}

// GroupAPIKeys returns a group's keys, which upload to all its products, newest first, revoked
// ones included.
func GroupAPIKeys(ctx context.Context, db *sql.DB, groupID int64) ([]APIKeyInfo, error) {
	return listKeys(ctx, db, "group_id", groupID)
}

// APIKeyGroup returns the group of a group key, or ErrNotFound for an unknown or product key.
func APIKeyGroup(ctx context.Context, db *sql.DB, id string) (int64, error) {
	var group int64
	err := db.QueryRowContext(ctx, `SELECT group_id FROM api_keys WHERE id = ? AND group_id IS NOT NULL`, id).Scan(&group)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	return group, err
}

func listKeys(ctx context.Context, db *sql.DB, column string, id int64) ([]APIKeyInfo, error) {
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

// APIKeyProduct returns the name of the product a key belongs to, or ErrNotFound.
func APIKeyProduct(ctx context.Context, db *sql.DB, id string) (string, error) {
	var name string
	err := db.QueryRowContext(ctx, `SELECT p.name FROM api_keys k JOIN products p ON p.id = k.product_id
		WHERE k.id = ?`, id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return name, err
}
