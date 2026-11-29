-- The first schema. Times are Unix seconds (UTC); SHA-256 values are lower-case hex unless the
-- column name says otherwise.

-- A product is one firmware, served under /<name>/. Its Public Key checks every upload.
CREATE TABLE products (
    id                  INTEGER PRIMARY KEY,
    name                TEXT    NOT NULL UNIQUE,
    public_key_pem      TEXT    NOT NULL,
    -- SHA-256 of the device token devices send as a Bearer token; NULL when none is required.
    device_token_sha256 TEXT,
    created_at          INTEGER NOT NULL
);

-- An image is stored once per product at images/<product>/<sha256>.bin, whatever the number of
-- releases and channels that use it.
CREATE TABLE images (
    product_id INTEGER NOT NULL REFERENCES products (id) ON DELETE CASCADE,
    sha256     TEXT    NOT NULL,
    size       INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (product_id, sha256)
) WITHOUT ROWID;

-- A release is one signed Manifest accepted for one channel. The rows for a channel are its
-- history.
CREATE TABLE releases (
    id          INTEGER PRIMARY KEY,
    product_id  INTEGER NOT NULL REFERENCES products (id) ON DELETE CASCADE,
    channel     TEXT    NOT NULL,
    version     TEXT    NOT NULL,
    sha256      TEXT    NOT NULL,
    -- The Manifest as uploaded; the url is rewritten when it's served.
    manifest    TEXT    NOT NULL,
    uploaded_by TEXT    NOT NULL,
    uploaded_at INTEGER NOT NULL,
    UNIQUE (product_id, channel, version),
    FOREIGN KEY (product_id, sha256) REFERENCES images (product_id, sha256)
);

CREATE INDEX releases_by_image ON releases (product_id, sha256);

-- The release each channel serves. A channel exists once it has had a release.
CREATE TABLE channels (
    product_id         INTEGER NOT NULL REFERENCES products (id) ON DELETE CASCADE,
    name               TEXT    NOT NULL,
    current_release_id INTEGER NOT NULL REFERENCES releases (id),
    changed_at         INTEGER NOT NULL,
    PRIMARY KEY (product_id, name)
) WITHOUT ROWID;

-- People who logged in. OIDC users are kept by issuer and subject; the break-glass account has
-- kind 'local' and its ADMIN_USER as subject.
CREATE TABLE users (
    id            INTEGER PRIMARY KEY,
    kind          TEXT    NOT NULL CHECK (kind IN ('oidc', 'local')),
    issuer        TEXT    NOT NULL DEFAULT '',
    subject       TEXT    NOT NULL,
    name          TEXT    NOT NULL DEFAULT '',
    email         TEXT    NOT NULL DEFAULT '',
    created_at    INTEGER NOT NULL,
    last_login_at INTEGER,
    UNIQUE (kind, issuer, subject)
);

-- Browser sessions. Only the SHA-256 of the cookie's session ID is stored.
CREATE TABLE sessions (
    id_sha256    TEXT    PRIMARY KEY,
    user_id      INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    csrf_token   TEXT    NOT NULL,
    created_at   INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL
) WITHOUT ROWID;

CREATE INDEX sessions_by_user ON sessions (user_id);

-- Upload keys, espms_<id>_<secret>. Only the SHA-256 of the secret is stored.
CREATE TABLE api_keys (
    id            TEXT    PRIMARY KEY,
    secret_sha256 TEXT    NOT NULL,
    product_id    INTEGER NOT NULL REFERENCES products (id) ON DELETE CASCADE,
    -- Comma-separated channels the key may upload to; NULL for all of the product's channels.
    channels      TEXT,
    name          TEXT    NOT NULL,
    created_by    TEXT    NOT NULL,
    created_at    INTEGER NOT NULL,
    last_used_at  INTEGER,
    revoked_at    INTEGER
) WITHOUT ROWID;

-- Who uploaded, made current, deleted or changed what. Product is a name, not a reference, so the
-- entries outlive a deleted product.
CREATE TABLE audit_log (
    id      INTEGER PRIMARY KEY,
    at      INTEGER NOT NULL,
    actor   TEXT    NOT NULL,
    action  TEXT    NOT NULL,
    product TEXT    NOT NULL DEFAULT '',
    -- JSON with the action's details.
    detail  TEXT    NOT NULL DEFAULT '{}'
);

CREATE INDEX audit_log_by_time ON audit_log (at);

-- Daily counts: kind 'manifest' counts fetches of a channel's Manifest (subject is the channel),
-- kind 'image' counts downloads of an image (subject is its SHA-256), which the product page shows
-- next to the releases that use it. Day is the UTC date, YYYY-MM-DD.
CREATE TABLE daily_counts (
    day        TEXT    NOT NULL,
    product_id INTEGER NOT NULL REFERENCES products (id) ON DELETE CASCADE,
    kind       TEXT    NOT NULL CHECK (kind IN ('manifest', 'image')),
    subject    TEXT    NOT NULL,
    count      INTEGER NOT NULL,
    PRIMARY KEY (product_id, day, kind, subject)
) WITHOUT ROWID;

CREATE INDEX daily_counts_by_day ON daily_counts (day);
