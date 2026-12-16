package store

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	productName = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
	channelName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)
	sha256Hex   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// reservedNames are the server's own top-level paths, which can't be product names.
var reservedNames = map[string]bool{
	"admin": true, "api": true, "login": true, "logout": true, "oidc": true, "static": true,
	"healthz": true, "favicon.ico": true, "robots.txt": true, ".well-known": true, "install": true,
}

// CheckProductName reports why name can't be a product's name, or nil if it can.
func CheckProductName(name string) error {
	if !productName.MatchString(name) {
		return badInput("Product name %q must be 1–32 of a–z, 0–9 and -.", name)
	}
	if reservedNames[name] {
		return badInput("Product name %q is one of the server's own paths.", name)
	}
	return nil
}

// ValidChannel reports whether name is a channel name a device can ask for: 1–32 of
// [A-Za-z0-9_-], as EspManager's setChannel() accepts.
func ValidChannel(name string) bool { return channelName.MatchString(name) }

// ValidSHA256 reports whether s is a SHA-256 in lower-case hex.
func ValidSHA256(s string) bool { return sha256Hex.MatchString(s) }

// Product is one firmware served under /<name>/.
type Product struct {
	ID   int64
	Name string
	// PublicKeyPEM is the product's own Public Key, "" when it uses its group's (see KeyInEffect).
	PublicKeyPEM string
	// GroupID is the product's group, 0 for none.
	GroupID int64
	// deviceToken is the SHA-256 of the device token, nil when none is required.
	deviceToken []byte
	// Install is the public install page's settings.
	Install InstallPage
}

// InstallPage is a product's public install page (US19.11.5). Slug, the link's secret part, is ""
// while the page is off; the other settings stay. The page offers ReleaseID when it isn't 0
// (pinned), otherwise Channel's current release.
type InstallPage struct {
	Slug      string
	Channel   string
	ReleaseID int64
}

// On reports whether the page is switched on.
func (p InstallPage) On() bool { return p.Slug != "" }

// RequiresToken reports whether devices must send a token.
func (p *Product) RequiresToken() bool { return p.deviceToken != nil }

// TokenMatches reports, in constant time, whether token is the product's device token.
func (p *Product) TokenMatches(token string) bool {
	if p.deviceToken == nil {
		return true
	}
	sum := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(sum[:], p.deviceToken) == 1
}

// CreateProduct adds a product in the group groupID (0 for none; a group deleted meanwhile also
// leaves it in none). publicKeyPEM must be an ECDSA P-256 Public Key, or "" for a product that
// uses its group's. A bad name or key is a *BadInput, a name in use ErrProductExists.
func CreateProduct(ctx context.Context, db *sql.DB, name, publicKeyPEM string, groupID int64, actor string) (*Product, error) {
	name = strings.TrimSpace(name)
	if err := CheckProductName(name); err != nil {
		return nil, err
	}
	publicKeyPEM, err := CleanPublicKey(publicKeyPEM)
	if err != nil {
		return nil, err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM products WHERE name = ?`, name).Scan(&n); err != nil {
		return nil, err
	} else if n > 0 {
		return nil, ErrProductExists
	}
	var group any
	detail := map[string]any{}
	if groupID != 0 {
		var groupName string
		err := tx.QueryRowContext(ctx, `SELECT name FROM product_groups WHERE id = ?`, groupID).Scan(&groupName)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		if err == nil {
			group, detail["group"] = groupID, groupName
		}
	}
	res, err := tx.ExecContext(ctx,
		`INSERT INTO products (name, public_key_pem, group_id, created_at) VALUES (?, ?, ?, ?)`,
		name, publicKeyPEM, group, time.Now().Unix())
	if err != nil {
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	if err := audit(ctx, tx, actor, "create-product", name, detail); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	p := &Product{ID: id, Name: name, PublicKeyPEM: publicKeyPEM, Install: InstallPage{Channel: "stable"}}
	if group != nil {
		p.GroupID = groupID
	}
	return p, nil
}

// ProductByName returns a product, or ErrNotFound.
func ProductByName(ctx context.Context, db *sql.DB, name string) (*Product, error) {
	if CheckProductName(name) != nil {
		return nil, ErrNotFound
	}
	return scanProduct(db.QueryRowContext(ctx, `SELECT `+productColumns+` FROM products WHERE name = ?`, name).Scan)
}

// ProductByInstallSlug returns the product whose public install page is switched on with this
// link, or ErrNotFound.
func ProductByInstallSlug(ctx context.Context, db *sql.DB, slug string) (*Product, error) {
	if !installSlug.MatchString(slug) {
		return nil, ErrNotFound
	}
	return scanProduct(db.QueryRowContext(ctx, `SELECT `+productColumns+` FROM products WHERE install_slug = ?`, slug).Scan)
}

var installSlug = regexp.MustCompile(`^[0-9a-f]{32}$`)

const productColumns = `id, name, public_key_pem, device_token_sha256, group_id,
	install_slug, install_channel, install_release_id`

func scanProduct(scan func(...any) error) (*Product, error) {
	p := &Product{}
	var token, slug sql.NullString
	var group, release sql.NullInt64
	err := scan(&p.ID, &p.Name, &p.PublicKeyPEM, &token, &group, &slug, &p.Install.Channel, &release)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	p.GroupID = group.Int64
	p.Install.Slug = slug.String
	p.Install.ReleaseID = release.Int64
	if token.Valid {
		if p.deviceToken, err = hex.DecodeString(token.String); err != nil || len(p.deviceToken) != sha256.Size {
			return nil, fmt.Errorf("product %s: damaged device token hash", p.Name)
		}
	}
	return p, nil
}

// NewInstallSlug returns a new secret for a public install page's link: 128 random bits in hex.
func NewInstallSlug() string { return randomHex(16) }

// UpdateInstallPage changes the product's public install page: action "on" switches it on
// (keeping its link if it was on), "off" off, "new-link" gives it a new link, and "offer" changes
// what it offers to offer: "channel:<name>" follows that channel's current release,
// "release:<id>" pins one of the product's releases. The change is audited as
// public-install-<action>. Anything else is a *BadInput.
func UpdateInstallPage(ctx context.Context, db *sql.DB, product *Product, action, offer, actor string) error {
	page := product.Install
	switch action {
	case "on":
		if !page.On() {
			page.Slug = NewInstallSlug()
		}
	case "off":
		page.Slug = ""
	case "new-link":
		if !page.On() {
			return badInput("Switch the public install page on first.")
		}
		page.Slug = NewInstallSlug()
	case "offer":
		kind, value, _ := strings.Cut(offer, ":")
		switch kind {
		case "channel":
			if !ValidChannel(value) {
				return badInput("That isn't a channel name.")
			}
			page.Channel, page.ReleaseID = value, 0
		case "release":
			id, err := strconv.ParseInt(value, 10, 64)
			if err != nil || id <= 0 {
				return badInput("Choose a release to offer.")
			}
			page.ReleaseID = id
		default:
			return badInput("Choose what the page offers.")
		}
	default:
		return badInput("The form asked for nothing the server knows.")
	}
	return setInstallPage(ctx, db, product, page, actor, "public-install-"+action)
}

// setInstallPage stores the product's public install page settings and audits the change as
// action. A pinned release must be one of the product's releases.
func setInstallPage(ctx context.Context, db *sql.DB, product *Product, page InstallPage, actor, action string) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	detail := map[string]any{"on": page.On(), "channel": page.Channel}
	var release any
	if page.ReleaseID != 0 {
		var version string
		err := tx.QueryRowContext(ctx, `SELECT version FROM releases WHERE product_id = ? AND id = ?`,
			product.ID, page.ReleaseID).Scan(&version)
		if errors.Is(err, sql.ErrNoRows) {
			return badInput("That release isn't one of %s's.", product.Name)
		}
		if err != nil {
			return err
		}
		release = page.ReleaseID
		detail["pinned"] = version
	}
	var slug any
	if page.Slug != "" {
		slug = page.Slug
	}
	if _, err := tx.ExecContext(ctx, `UPDATE products SET install_slug = ?, install_channel = ?,
		install_release_id = ? WHERE id = ?`, slug, page.Channel, release, product.ID); err != nil {
		return err
	}
	if err := audit(ctx, tx, actor, action, product.Name, detail); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	product.Install = page
	return nil
}

// Device tokens are 16 to 256 characters of printable ASCII without spaces: devices send them
// in an HTTP header (Authorization: Bearer <token>).
const (
	minDeviceToken = 16
	maxDeviceToken = 256
)

// CheckDeviceToken returns a BadInput saying why token can't be a device token, or nil.
func CheckDeviceToken(token string) error {
	if len(token) < minDeviceToken || len(token) > maxDeviceToken {
		return badInput("A device token must be %d to %d characters.", minDeviceToken, maxDeviceToken)
	}
	for i := 0; i < len(token); i++ {
		if token[i] <= ' ' || token[i] > '~' {
			return badInput("A device token may only hold letters, digits and punctuation: no spaces or other characters.")
		}
	}
	return nil
}

// SetDeviceToken makes devices send token for the product, or removes the requirement when token
// is empty, and records it in the audit log as actor's set-device-token. A token CheckDeviceToken
// refuses gives its BadInput. Only the token's SHA-256 is stored.
func SetDeviceToken(ctx context.Context, db *sql.DB, product *Product, token, actor string) error {
	var value any
	var sum []byte
	if token != "" {
		if err := CheckDeviceToken(token); err != nil {
			return err
		}
		s := sha256.Sum256([]byte(token))
		sum = s[:]
		value = hex.EncodeToString(sum)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE products SET device_token_sha256 = ? WHERE id = ?`, value, product.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if err := audit(ctx, tx, actor, "set-device-token", product.Name, map[string]any{"required": token != ""}); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	product.deviceToken = sum
	return nil
}

// CurrentRelease is what a channel serves.
type CurrentRelease struct {
	Version  string
	SHA256   string
	Manifest string
}

// Current returns the release a product's channel serves, or ErrNotFound when the channel has
// none.
func Current(ctx context.Context, db *sql.DB, productID int64, channel string) (*CurrentRelease, error) {
	r := &CurrentRelease{}
	err := db.QueryRowContext(ctx, `
		SELECT r.version, r.sha256, r.manifest
		FROM channels c JOIN releases r ON r.id = c.current_release_id
		WHERE c.product_id = ? AND c.name = ?`, productID, channel).
		Scan(&r.Version, &r.SHA256, &r.Manifest)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return r, err
}

// ImageSize returns the size of a product's stored image, or ErrNotFound.
func ImageSize(ctx context.Context, db *sql.DB, productID int64, sha string) (int64, error) {
	var size int64
	err := db.QueryRowContext(ctx, `SELECT size FROM images WHERE product_id = ? AND sha256 = ?`,
		productID, sha).Scan(&size)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	return size, err
}

// ImageUsers returns how many of the product's releases use the image with that SHA-256.
func ImageUsers(ctx context.Context, db *sql.DB, productID int64, sha string) (int, error) {
	var n int
	err := db.QueryRowContext(ctx, `SELECT count(*) FROM releases WHERE product_id = ? AND sha256 = ?`, productID, sha).Scan(&n)
	return n, err
}

// ImageKnown reports whether the product with that name has an image, or a factory image, with
// that SHA-256.
func ImageKnown(ctx context.Context, db *sql.DB, product, sha string) (bool, error) {
	var n int
	err := db.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM images i JOIN products p ON p.id = i.product_id WHERE p.name = ? AND i.sha256 = ?) +
		(SELECT count(*) FROM factory_images f JOIN products p ON p.id = f.product_id WHERE p.name = ? AND f.sha256 = ?)`,
		product, sha, product, sha).Scan(&n)
	return n > 0, err
}
