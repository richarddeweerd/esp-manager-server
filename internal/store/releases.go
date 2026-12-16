package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/richarddeweerd/esp-manager-server/internal/manifest"
)

// NewRelease is an accepted upload, about to become its channel's current release.
type NewRelease struct {
	Product   *Product
	Channel   string
	Version   string
	SHA256    string
	Size      int64
	Manifest  string
	Downgrade bool
	// DowngradeFrom is the versions the Manifest's downgradeFrom names, as written.
	DowngradeFrom []string
	UploadedBy    string
	// Factory, when set, is the factory image uploaded with the release. It's stored with the app
	// image, replacing the one that had, also when the release itself changes nothing.
	Factory *FactoryImage
}

// Conflict is why a release can't be published on its channel.
type Conflict struct {
	// Code is version-exists, older-than-current or downgrade-not-from-current.
	Code string
	// Current is the version the channel serves.
	Current string
}

func (c *Conflict) Error() string {
	switch c.Code {
	case "version-exists":
		return fmt.Sprintf("version %s is already on this channel", c.Current)
	case "downgrade-not-from-current":
		return fmt.Sprintf("the downgrade doesn't name the channel's current release, %s", c.Current)
	}
	return fmt.Sprintf("older than the channel's current release, %s", c.Current)
}

// Published says what Publish did.
type Published struct {
	// Previous is the version the channel served before, empty for a new channel.
	Previous string
	// Unchanged is set when the same Manifest was already the channel's current release.
	Unchanged bool
	// ReplacedFactory is the SHA-256 of a factory image the upload replaced, whose file can go.
	ReplacedFactory string
}

// Publish stores the release and makes it its channel's current one, in one transaction:
//   - the same Manifest as the current release changes nothing;
//   - a version already in the channel's history, or one as new as the current release by SemVer
//     precedence, is a version-exists Conflict;
//   - an older version than the current release is an older-than-current Conflict unless the
//     release is a downgrade, and a downgrade-not-from-current Conflict when its downgradeFrom
//     doesn't name the current version, since devices running that version would ignore it.
//
// placeImage runs once those checks pass, before the transaction commits, to put the image (and the
// factory image, if any) where they're fetched from, so no device ever reads a Manifest whose
// image isn't there.
func Publish(ctx context.Context, db *sql.DB, r NewRelease, placeImage func() error) (*Published, error) {
	version, err := manifest.ParseSemVer(r.Version)
	if err != nil {
		return nil, err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	out := &Published{}
	var currentManifest string
	err = tx.QueryRowContext(ctx, `
		SELECT r.version, r.manifest FROM channels c JOIN releases r ON r.id = c.current_release_id
		WHERE c.product_id = ? AND c.name = ?`, r.Product.ID, r.Channel).Scan(&out.Previous, &currentManifest)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return nil, err
	case currentManifest == r.Manifest:
		out.Unchanged = true
		if r.Factory == nil {
			return out, nil
		}
		return out, addFactory(ctx, tx, r, out, placeImage)
	default:
		current, err := manifest.ParseSemVer(out.Previous)
		if err != nil {
			return nil, fmt.Errorf("the current release's version %q: %w", out.Previous, err)
		}
		switch c := manifest.Compare(version, current); {
		case c == 0:
			return nil, &Conflict{Code: "version-exists", Current: out.Previous}
		case c < 0 && !r.Downgrade:
			return nil, &Conflict{Code: "older-than-current", Current: out.Previous}
		case c < 0 && !slices.Contains(r.DowngradeFrom, out.Previous):
			return nil, &Conflict{Code: "downgrade-not-from-current", Current: out.Previous}
		}
	}
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM releases WHERE product_id = ? AND channel = ? AND version = ?`,
		r.Product.ID, r.Channel, r.Version).Scan(&n); err != nil {
		return nil, err
	}
	if n > 0 {
		return nil, &Conflict{Code: "version-exists", Current: out.Previous}
	}

	now := time.Now().Unix()
	if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO images (product_id, sha256, size, created_at)
		VALUES (?, ?, ?, ?)`, r.Product.ID, r.SHA256, r.Size, now); err != nil {
		return nil, err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO releases
		(product_id, channel, version, sha256, manifest, uploaded_by, uploaded_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		r.Product.ID, r.Channel, r.Version, r.SHA256, r.Manifest, r.UploadedBy, now)
	if err != nil {
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO channels (product_id, name, current_release_id, changed_at)
		VALUES (?, ?, ?, ?) ON CONFLICT (product_id, name) DO UPDATE
		SET current_release_id = excluded.current_release_id, changed_at = excluded.changed_at`,
		r.Product.ID, r.Channel, id, now); err != nil {
		return nil, err
	}
	detail := map[string]any{
		"channel": r.Channel, "version": r.Version, "sha256": r.SHA256, "previous": out.Previous,
		"downgrade": r.Downgrade,
	}
	if r.Factory != nil {
		if out.ReplacedFactory, err = setFactoryImage(ctx, tx, r.Product.ID, r.Factory); err != nil {
			return nil, err
		}
		detail["factory_sha256"], detail["chip"] = r.Factory.SHA256, r.Factory.Chip
	}
	if err := audit(ctx, tx, r.UploadedBy, "upload", r.Product.Name, detail); err != nil {
		return nil, err
	}
	if err := placeImage(); err != nil {
		return nil, err
	}
	return out, tx.Commit()
}

// addFactory stores the factory image uploaded with a release the channel serves already.
func addFactory(ctx context.Context, tx *sql.Tx, r NewRelease, out *Published, placeImage func() error) error {
	var err error
	if out.ReplacedFactory, err = setFactoryImage(ctx, tx, r.Product.ID, r.Factory); err != nil {
		return err
	}
	if err := audit(ctx, tx, r.UploadedBy, "add-factory-image", r.Product.Name, map[string]any{
		"channel": r.Channel, "version": r.Version, "sha256": r.SHA256, "factory_sha256": r.Factory.SHA256,
		"chip": r.Factory.Chip,
	}); err != nil {
		return err
	}
	if err := placeImage(); err != nil {
		return err
	}
	return tx.Commit()
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// RecordLogin records in the audit log that actor logged in, by method.
func RecordLogin(ctx context.Context, db *sql.DB, actor, method string) error {
	return audit(ctx, db, actor, "login", "", map[string]any{"method": method})
}

var macAddress = regexp.MustCompile(`^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`)

// Flash is what the install page reports after installing a release on a board: Result "ok" or
// "failed", the board's chip and MAC address as esptool-js read them, and the error when it
// failed.
type Flash struct {
	Result, Chip, MAC, Error string
}

// RecordFlash records in the audit log what the install page did with the product's release
// releaseID. A report that isn't valid is a *BadInput, an unknown release ErrNotFound.
func RecordFlash(ctx context.Context, db *sql.DB, product *Product, releaseID int64, f Flash, actor string) error {
	f.MAC = strings.ToLower(f.MAC)
	if (f.Result != "ok" && f.Result != "failed") || len(f.Chip) > 32 || !printable(f.Chip) ||
		(f.MAC != "" && !macAddress.MatchString(f.MAC)) || len(f.Error) > 300 || !printable(f.Error) {
		return badInput("result, chip, mac or error isn't valid")
	}
	rel, err := ReleaseByID(ctx, db, product.ID, releaseID)
	if err != nil {
		return err
	}
	detail := map[string]any{"channel": rel.Channel, "version": rel.Version, "sha256": rel.SHA256,
		"result": f.Result, "chip": f.Chip, "mac": f.MAC}
	if f.Error != "" {
		detail["error"] = f.Error
	}
	return audit(ctx, db, actor, "flash-device", product.Name, detail)
}

func audit(ctx context.Context, db execer, actor, action, product string, detail map[string]any) error {
	d, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, `INSERT INTO audit_log (at, actor, action, product, detail) VALUES (?, ?, ?, ?, ?)`,
		time.Now().Unix(), actor, action, product, string(d))
	return err
}
