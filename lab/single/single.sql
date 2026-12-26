CREATE TABLE route (
 name text PRIMARY KEY REFERENCES lastvn.identities,
 owner text NOT NULL CHECK(owner IN ('de','ru')),
 rev bigint NOT NULL DEFAULT 1
);
CREATE TABLE qos (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 config jsonb NOT NULL
);
CREATE VIEW policy AS
 SELECT name, owner, rev, mbps, quota_bytes, blocked OR revoked AS denied,
        downloaded, uploaded
 FROM route JOIN lastvn.limits USING(name)
 JOIN lastvn.subscriptions USING(name) JOIN lastvn.traffic USING(name);

-- Only the DE control transaction may change ownership and limits.
CREATE FUNCTION reserve(node text, nick text, d int, u int)
RETURNS TABLE(down bigint, up bigint, rate int)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE p policy%ROWTYPE;
BEGIN
 IF node NOT IN ('de','ru') OR node IS NULL OR
    (session_user = 'lab_ru' AND node <> 'ru') OR
    d IS NULL OR u IS NULL OR d < 0 OR u < 0 OR d::bigint+u > 1048576 THEN
   RAISE EXCEPTION 'Invalid grant';
 END IF;
 PERFORM 1 FROM route WHERE name=nick FOR UPDATE;
 IF NOT FOUND THEN RETURN; END IF;
 SELECT * INTO STRICT p FROM policy WHERE name=nick;
 IF p.owner <> node OR p.denied THEN RETURN; END IF;
 down := d;
 up := u;
 IF p.quota_bytes > 0 THEN
   down := least(d, greatest(0,p.quota_bytes-p.downloaded-p.uploaded));
   up := least(u, greatest(0,p.quota_bytes-p.downloaded-p.uploaded-down));
 END IF;
 IF down+up=0 THEN RETURN; END IF;
 SELECT least(nullif(p.mbps,0), (config->>'pir')::int) INTO STRICT rate FROM qos;
 UPDATE lastvn.traffic SET downloaded=downloaded+down, uploaded=uploaded+up WHERE name=nick;
 RETURN NEXT;
END $$;
REVOKE ALL ON FUNCTION reserve(text,text,int,int) FROM PUBLIC;
CREATE ROLE lab_ru LOGIN;
GRANT SELECT ON policy,qos TO lab_ru;
GRANT EXECUTE ON FUNCTION reserve(text,text,int,int) TO lab_ru;
