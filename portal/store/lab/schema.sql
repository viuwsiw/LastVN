BEGIN;
CREATE TABLE portal.shop_members(
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 email text UNIQUE,
 vpn_name text UNIQUE,
 telegram_id bigint UNIQUE,
 created_at timestamptz NOT NULL DEFAULT now(),
 CHECK ((email IS NULL) <> (vpn_name IS NULL)),
 CHECK (email IS NULL OR email=lower(email))
);
CREATE TABLE portal.shop_sessions(
 sid text PRIMARY KEY, member bigint NOT NULL REFERENCES portal.shop_members ON DELETE CASCADE,
 expires timestamptz NOT NULL
);
CREATE TABLE portal.shop_challenges(
 browser text PRIMARY KEY, kind text NOT NULL CHECK(kind IN ('register','mail','approve','link')),
 identity text NOT NULL, proof text UNIQUE, telegram_id bigint, attempts smallint NOT NULL DEFAULT 0,
 decision boolean, expires timestamptz NOT NULL
);
CREATE TABLE portal.shop_plans(
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, member bigint NOT NULL REFERENCES portal.shop_members,
 sku text NOT NULL, starts timestamptz, ends timestamptz,
 CHECK ((starts IS NULL AND ends IS NULL) OR (starts IS NOT NULL AND ends IS NOT NULL AND ends>starts))
);
GRANT SELECT, INSERT ON portal.shop_members TO shop_app;
GRANT UPDATE(telegram_id) ON portal.shop_members TO shop_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON portal.shop_sessions,portal.shop_challenges TO shop_app;
GRANT SELECT, INSERT, UPDATE ON portal.shop_plans TO shop_app;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA portal TO shop_app;
COMMIT;
