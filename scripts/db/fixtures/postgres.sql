-- @@@ cluster
CREATE ROLE app_owner NOLOGIN;
CREATE ROLE app_reader NOLOGIN;
CREATE DATABASE shop OWNER app_owner;
REVOKE CONNECT ON DATABASE shop FROM PUBLIC;
GRANT CONNECT ON DATABASE shop TO app_reader;
ALTER DATABASE shop SET work_mem = '5MB';
ALTER DATABASE shop CONNECTION LIMIT 40;
COMMENT ON DATABASE shop IS 'e2e shop database';
CREATE DATABASE "we""ird 'db' =x" OWNER app_owner;
-- @@@ shop
SET ROLE app_owner;
CREATE TABLE customers (
  id serial PRIMARY KEY,
  name text NOT NULL,
  bio text,
  avatar bytea,
  prefs jsonb,
  born date,
  created timestamptz NOT NULL DEFAULT '2026-01-02 03:04:05+00',
  score numeric(12, 3),
  ratio double precision,
  active boolean
);
INSERT INTO customers (name, bio, avatar, prefs, born, score, ratio, active) VALUES
  ('Ada Lovelace', 'first programmer', '\xdeadbeef', '{"theme": "dark", "n": [1, 2, 3]}', '1815-12-10', 1234.5, 0.5, true),
  ('Юлія Українка', 'Ünï©ødé 日本語 🙂', '\x00ff00', '{"unicode": "日本語"}', '1871-02-25', -7.125, NULL, false),
  ('Null Person', NULL, NULL, NULL, NULL, NULL, NULL, NULL);
CREATE TABLE orders (
  id bigserial PRIMARY KEY,
  customer_id int NOT NULL REFERENCES customers (id),
  total numeric(10, 2) NOT NULL,
  placed timestamptz NOT NULL DEFAULT '2026-02-03 04:05:06+00',
  note text,
  touched boolean NOT NULL DEFAULT false
);
INSERT INTO orders (customer_id, total, note) SELECT 1 + g % 3, g * 1.25, 'order ' || g FROM generate_series(1, 500) g;
CREATE SEQUENCE ticket START 1000;
SELECT setval('ticket', 1234, true);
CREATE VIEW order_totals AS SELECT customer_id, sum(total) AS total FROM orders GROUP BY customer_id;
CREATE FUNCTION touch() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN NEW.touched := true; RETURN NEW; END $$;
CREATE TRIGGER orders_touch BEFORE INSERT ON orders FOR EACH ROW EXECUTE FUNCTION touch();
RESET ROLE;
SELECT lo_from_bytea(16500, 'large object data of the e2e shop'::bytea);
ALTER LARGE OBJECT 16500 OWNER TO app_owner;
-- @@@ weird
SET ROLE app_owner;
CREATE TABLE t (id int PRIMARY KEY, v text);
INSERT INTO t VALUES (1, 'one'), (2, 'two ''quoted'' "double"');
