package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// FactoryImage is the whole flash for an empty device, stored with the app image it holds.
type FactoryImage struct {
	AppSHA256 string
	SHA256    string
	Size      int64
	Chip      string
	ChipID    int
	FlashSize int64
	CreatedAt time.Time
}

// FactoryImageFor returns the factory image that holds the product's app image with that SHA-256,
// or ErrNotFound.
func FactoryImageFor(ctx context.Context, db *sql.DB, productID int64, appSHA string) (*FactoryImage, error) {
	f := &FactoryImage{}
	var at int64
	err := db.QueryRowContext(ctx, `SELECT app_sha256, sha256, size, chip, chip_id, flash_size, created_at
		FROM factory_images WHERE product_id = ? AND app_sha256 = ?`, productID, appSHA).
		Scan(&f.AppSHA256, &f.SHA256, &f.Size, &f.Chip, &f.ChipID, &f.FlashSize, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	f.CreatedAt = time.Unix(at, 0)
	return f, err
}

// setFactoryImage stores f for the product's app image f.AppSHA256, in place of the one it had,
// and returns that one's SHA-256 when it was a different file.
func setFactoryImage(ctx context.Context, tx *sql.Tx, productID int64, f *FactoryImage) (string, error) {
	var old string
	err := tx.QueryRowContext(ctx, `SELECT sha256 FROM factory_images WHERE product_id = ? AND app_sha256 = ?`,
		productID, f.AppSHA256).Scan(&old)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO factory_images
		(product_id, app_sha256, sha256, size, chip, chip_id, flash_size, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (product_id, app_sha256) DO UPDATE SET sha256 = excluded.sha256, size = excluded.size,
			chip = excluded.chip, chip_id = excluded.chip_id, flash_size = excluded.flash_size,
			created_at = excluded.created_at`,
		productID, f.AppSHA256, f.SHA256, f.Size, f.Chip, f.ChipID, f.FlashSize, time.Now().Unix()); err != nil {
		return "", err
	}
	if old == f.SHA256 {
		old = ""
	}
	return old, nil
}
