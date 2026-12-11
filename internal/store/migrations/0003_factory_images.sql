-- A factory image is the whole flash of an empty device: bootloader, partition table and an app
-- image. Each belongs to the app image it holds, at most one per app image, and goes with it. Its
-- file is images/<product>/<sha256>.bin like an app image's, but devices are never sent it: only
-- the admin interface's install page fetches it.
CREATE TABLE factory_images (
    product_id INTEGER NOT NULL,
    app_sha256 TEXT    NOT NULL,
    sha256     TEXT    NOT NULL,
    size       INTEGER NOT NULL,
    -- The chip its bootloader is built for, as esptool names it (ESP32-S3), and its image chip id.
    chip       TEXT    NOT NULL,
    chip_id    INTEGER NOT NULL,
    -- The flash size in bytes its bootloader asks for.
    flash_size INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (product_id, app_sha256),
    FOREIGN KEY (product_id, app_sha256) REFERENCES images (product_id, sha256) ON DELETE CASCADE
) WITHOUT ROWID;

CREATE INDEX factory_images_by_sha256 ON factory_images (product_id, sha256);
