package store

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"time"
)

// What devices are served and what boards are installed with: a channel serves its current
// release, and a product's public install page offers its pinned release or its channel's
// current one. Devices, the admin pages, publishing and Make current all ask here.

// ServedRelease returns the release a channel of the product serves, or ErrNotFound.
func ServedRelease(ctx context.Context, db *sql.DB, productID int64, channel string) (*Release, error) {
	return servedRelease(ctx, db, productID, channel)
}

func servedRelease(ctx context.Context, q queryer, productID int64, channel string) (*Release, error) {
	r, err := scanRelease(q.QueryRowContext(ctx, `SELECT `+releaseColumns+`
		FROM channels c JOIN releases r ON r.id = c.current_release_id
		JOIN images i ON i.product_id = r.product_id AND i.sha256 = r.sha256
		WHERE c.product_id = ? AND c.name = ?`, productID, channel).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return r, err
}

// Offer is a release to install on an empty board, with its factory image; Factory is nil when
// the release has none, and then it can't be installed.
type Offer struct {
	Release *Release
	Factory *FactoryImage
}

// ChannelOffer returns what a channel of the product serves, as an Offer; ErrNotFound when the
// channel serves nothing.
func ChannelOffer(ctx context.Context, db *sql.DB, productID int64, channel string) (*Offer, error) {
	r, err := servedRelease(ctx, db, productID, channel)
	if err != nil {
		return nil, err
	}
	return withFactory(ctx, db, productID, r)
}

// InstallPageOffer returns what the product's public install page offers: its pinned release, or
// its channel's current one; ErrNotFound when the channel serves nothing. It's the same whether
// the page is on or off.
func InstallPageOffer(ctx context.Context, db *sql.DB, product *Product) (*Offer, error) {
	r, err := offeredRelease(ctx, db, product)
	if err != nil {
		return nil, err
	}
	return withFactory(ctx, db, product.ID, r)
}

func offeredRelease(ctx context.Context, db *sql.DB, product *Product) (*Release, error) {
	if product.Install.ReleaseID != 0 {
		return ReleaseByID(ctx, db, product.ID, product.Install.ReleaseID)
	}
	return servedRelease(ctx, db, product.ID, product.Install.Channel)
}

func withFactory(ctx context.Context, db *sql.DB, productID int64, r *Release) (*Offer, error) {
	f, err := FactoryImageFor(ctx, db, productID, r.SHA256)
	if errors.Is(err, ErrNotFound) {
		return &Offer{Release: r}, nil
	}
	if err != nil {
		return nil, err
	}
	return &Offer{Release: r, Factory: f}, nil
}

// InstallCounts returns how many boards were installed from the product's public install page:
// with the release offered (0 for none) and with any release.
func InstallCounts(ctx context.Context, db *sql.DB, productID, offered int64, now time.Time) (withOffered, all Counts, err error) {
	counts, err := ProductCounts(ctx, db, productID, CountInstall, now)
	if err != nil {
		return Counts{}, Counts{}, err
	}
	for id, c := range counts {
		if offered != 0 && id == strconv.FormatInt(offered, 10) {
			withOffered = c
		}
		all.Today += c.Today
		all.Week += c.Week
		all.Month += c.Month
		all.All += c.All
	}
	return withOffered, all, nil
}
