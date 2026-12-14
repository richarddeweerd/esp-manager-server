package store

import (
	"context"
	"database/sql"
	"sync"
	"time"
)

// Counts and the audit log are kept this long.
const Retention = 400 * 24 * time.Hour

// Count kinds: a fetch of a channel's Manifest (subject: the channel), a download of an image
// (subject: its SHA-256), and a board installed from the public install page (subject: the
// release's id).
const (
	CountManifest = "manifest"
	CountImage    = "image"
	CountInstall  = "install"
)

type countKey struct {
	day       string
	productID int64
	kind      string
	subject   string
}

// Counter adds up fetches in memory, so devices checking for updates don't each cause a write;
// Flush writes them. No addresses are kept, only numbers per day.
type Counter struct {
	mu      sync.Mutex
	pending map[countKey]int64
	now     func() time.Time
}

// NewCounter returns an empty Counter.
func NewCounter() *Counter {
	return &Counter{pending: map[countKey]int64{}, now: time.Now}
}

// Day is the UTC date counts are kept under.
func Day(t time.Time) string { return t.UTC().Format("2006-01-02") }

// Add counts one fetch today.
func (c *Counter) Add(productID int64, kind, subject string) {
	c.mu.Lock()
	c.pending[countKey{Day(c.now()), productID, kind, subject}]++
	c.mu.Unlock()
}

// Flush writes what was counted since the last Flush. When writing fails, the counts are kept for
// the next try.
func (c *Counter) Flush(ctx context.Context, db *sql.DB) error {
	c.mu.Lock()
	pending := c.pending
	c.pending = map[countKey]int64{}
	c.mu.Unlock()
	if len(pending) == 0 {
		return nil
	}
	err := func() error {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		for k, n := range pending {
			// A product deleted in the meantime has no counts any more: the foreign key refuses
			// them, and that's right, so they're skipped.
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO daily_counts (day, product_id, kind, subject, count)
				SELECT ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM products WHERE id = ?)
				ON CONFLICT (product_id, day, kind, subject) DO UPDATE SET count = count + excluded.count`,
				k.day, k.productID, k.kind, k.subject, n, k.productID); err != nil {
				return err
			}
		}
		return tx.Commit()
	}()
	if err != nil {
		c.mu.Lock()
		for k, n := range pending {
			c.pending[k] += n
		}
		c.mu.Unlock()
	}
	return err
}

// Purge removes counts and audit entries older than Retention.
func Purge(ctx context.Context, db *sql.DB, now time.Time) error {
	cutoff := now.Add(-Retention)
	if _, err := db.ExecContext(ctx, `DELETE FROM daily_counts WHERE day < ?`, Day(cutoff)); err != nil {
		return err
	}
	_, err := db.ExecContext(ctx, `DELETE FROM audit_log WHERE at < ?`, cutoff.Unix())
	return err
}

// Counts are the fetches of one thing: today, in the last 7 and 30 days (today included), and
// in all the days kept.
type Counts struct {
	Today, Week, Month, All int64
}

// ProductCounts returns a product's counts of kind, by subject.
func ProductCounts(ctx context.Context, db *sql.DB, productID int64, kind string, now time.Time) (map[string]Counts, error) {
	today := Day(now)
	week, month := Day(now.AddDate(0, 0, -6)), Day(now.AddDate(0, 0, -29))
	rows, err := db.QueryContext(ctx, `
		SELECT subject,
			sum(CASE WHEN day = ? THEN count ELSE 0 END),
			sum(CASE WHEN day >= ? THEN count ELSE 0 END),
			sum(CASE WHEN day >= ? THEN count ELSE 0 END),
			sum(count)
		FROM daily_counts WHERE product_id = ? AND kind = ? GROUP BY subject`,
		today, week, month, productID, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]Counts{}
	for rows.Next() {
		var subject string
		var c Counts
		if err := rows.Scan(&subject, &c.Today, &c.Week, &c.Month, &c.All); err != nil {
			return nil, err
		}
		out[subject] = c
	}
	return out, rows.Err()
}
