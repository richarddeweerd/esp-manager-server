-- API keys for a whole group of products (0.5.0): a key belongs to one product or to one group,
-- never both. A group key may upload to every product in the group at the time of the upload.
-- SQLite can't change a column's NOT NULL or add a CHECK, so the table is made again.
CREATE TABLE api_keys_new (
    id            TEXT    PRIMARY KEY,
    secret_sha256 TEXT    NOT NULL,
    product_id    INTEGER REFERENCES products (id) ON DELETE CASCADE,
    group_id      INTEGER REFERENCES product_groups (id) ON DELETE CASCADE,
    -- Comma-separated channels the key may upload to; NULL for all channels.
    channels      TEXT,
    name          TEXT    NOT NULL,
    created_by    TEXT    NOT NULL,
    created_at    INTEGER NOT NULL,
    last_used_at  INTEGER,
    revoked_at    INTEGER,
    CHECK ((product_id IS NULL) <> (group_id IS NULL))
) WITHOUT ROWID;

INSERT INTO api_keys_new (id, secret_sha256, product_id, channels, name, created_by, created_at, last_used_at, revoked_at)
    SELECT id, secret_sha256, product_id, channels, name, created_by, created_at, last_used_at, revoked_at FROM api_keys;
DROP TABLE api_keys;
ALTER TABLE api_keys_new RENAME TO api_keys;
