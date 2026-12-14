-- The public install page (US19.11.5): a secret link anyone can install a product from, without
-- logging in. install_slug is the link's secret part, NULL while the page is off. The page offers
-- install_release_id when set (pinned), otherwise the current release of install_channel. The
-- settings stay when the page is switched off, so switching it on again offers the same.
ALTER TABLE products ADD COLUMN install_slug TEXT;
ALTER TABLE products ADD COLUMN install_channel TEXT NOT NULL DEFAULT 'stable';
ALTER TABLE products ADD COLUMN install_release_id INTEGER REFERENCES releases (id);

CREATE UNIQUE INDEX products_by_install_slug ON products (install_slug);

-- Daily counts gain kind 'install': boards installed from the public page (subject is the
-- release's id). SQLite can't change a CHECK constraint, so the table is made again.
CREATE TABLE daily_counts_new (
    day        TEXT    NOT NULL,
    product_id INTEGER NOT NULL REFERENCES products (id) ON DELETE CASCADE,
    kind       TEXT    NOT NULL CHECK (kind IN ('manifest', 'image', 'install')),
    subject    TEXT    NOT NULL,
    count      INTEGER NOT NULL,
    PRIMARY KEY (product_id, day, kind, subject)
) WITHOUT ROWID;

INSERT INTO daily_counts_new (day, product_id, kind, subject, count)
    SELECT day, product_id, kind, subject, count FROM daily_counts;
DROP TABLE daily_counts;
ALTER TABLE daily_counts_new RENAME TO daily_counts;
CREATE INDEX daily_counts_by_day ON daily_counts (day);
