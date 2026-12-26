CREATE TABLE route (
 name text PRIMARY KEY REFERENCES lastvn.identities,
 desired text NOT NULL CHECK(desired IN ('de','ru')),
 owner text NOT NULL DEFAULT 'de' CHECK(owner IN ('de','ru')),
 rev bigint NOT NULL DEFAULT 1
);
CREATE VIEW policy AS
 SELECT name, desired, owner, rev, mbps, quota_bytes, blocked OR revoked AS denied,
        downloaded, uploaded
 FROM route JOIN lastvn.limits USING(name)
 JOIN lastvn.subscriptions USING(name) JOIN lastvn.traffic USING(name);
