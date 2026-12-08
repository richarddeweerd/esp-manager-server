-- Product groups keep the product list readable: each product is in at most one group. Groups only
-- organise the admin interface; they don't change device addresses, tokens, keys or access.
CREATE TABLE product_groups (
    id          INTEGER PRIMARY KEY,
    name        TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    description TEXT    NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL
);

-- NULL for a product that isn't in a group.
ALTER TABLE products ADD COLUMN group_id INTEGER REFERENCES product_groups (id);

CREATE INDEX products_by_group ON products (group_id);
