CREATE FUNCTION lastvn.stop_shadow() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'VPN_PG_PRIMARY';
END $$;
CREATE TRIGGER stop_shadow BEFORE UPDATE ON lastvn.shadow_status
 FOR EACH STATEMENT EXECUTE FUNCTION lastvn.stop_shadow();
