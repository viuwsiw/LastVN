CREATE TABLE mirror (
 name text PRIMARY KEY, rev bigint NOT NULL, mbps integer NOT NULL,
 quota_bytes bigint NOT NULL, denied boolean NOT NULL, enabled boolean NOT NULL,
 expires timestamptz NOT NULL, downloaded bigint NOT NULL, uploaded bigint NOT NULL
);
