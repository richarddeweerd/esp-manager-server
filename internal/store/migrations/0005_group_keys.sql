-- Group Public Keys (0.5.0): a group may hold a Public Key its products use unless they have
-- their own. '' means none, for products too: a product's own key becomes optional.
ALTER TABLE product_groups ADD COLUMN public_key_pem TEXT NOT NULL DEFAULT '';
