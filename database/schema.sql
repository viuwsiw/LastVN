CREATE SCHEMA IF NOT EXISTS lastvn;
REVOKE ALL ON SCHEMA lastvn FROM PUBLIC;
CREATE TABLE IF NOT EXISTS lastvn.identities(
 name text PRIMARY KEY CHECK(name ~ '^[A-Za-z0-9_.-]{1,64}$')
);
CREATE TABLE IF NOT EXISTS lastvn.accounts(
 name text PRIMARY KEY REFERENCES lastvn.identities,
 salt bytea, pw bytea, mail text UNIQUE, binding text,
 CHECK ((salt IS NULL) = (pw IS NULL))
);
CREATE TABLE IF NOT EXISTS lastvn.telegram(
 name text PRIMARY KEY REFERENCES lastvn.identities, uid bigint NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS lastvn.subscriptions(
 name text PRIMARY KEY REFERENCES lastvn.identities,
 token text UNIQUE, revoked boolean NOT NULL,
 CHECK(token IS NULL OR token ~ '^[0-9a-f]{32}$')
);
CREATE TABLE IF NOT EXISTS lastvn.limits(
 name text PRIMARY KEY REFERENCES lastvn.identities,
 quota_bytes bigint NOT NULL CHECK(quota_bytes>=0),
 mbps integer NOT NULL CHECK(mbps>=0),
 port integer UNIQUE CHECK(port BETWEEN 1 AND 65535),
 blocked boolean NOT NULL, reset_usage boolean NOT NULL, extra jsonb NOT NULL
);
CREATE TABLE IF NOT EXISTS lastvn.traffic(
 name text PRIMARY KEY REFERENCES lastvn.identities,
 downloaded bigint CHECK(downloaded>=0), uploaded bigint CHECK(uploaded>=0)
);
CREATE OR REPLACE VIEW lastvn.personal_limits AS
 SELECT a.name,t.uid,l.mbps,l.quota_bytes,u.downloaded,u.uploaded,
 CASE WHEN l.quota_bytes>0 AND (u.downloaded IS NOT NULL OR u.uploaded IS NOT NULL)
 THEN greatest(0,l.quota_bytes-coalesce(u.downloaded,0)-coalesce(u.uploaded,0)) END AS remaining_bytes
 FROM lastvn.accounts a JOIN lastvn.telegram t USING(name)
 JOIN lastvn.subscriptions s USING(name) JOIN lastvn.limits l USING(name)
 LEFT JOIN lastvn.traffic u USING(name)
 WHERE NOT s.revoked AND NOT l.blocked AND a.binding=encode(sha256(convert_to(s.token,'UTF8')),'hex');
