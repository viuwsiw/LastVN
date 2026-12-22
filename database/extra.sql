
CREATE TABLE portal.bot_approval(id text PRIMARY KEY,browser text UNIQUE NOT NULL,name text,
 uid bigint,expires bigint NOT NULL,state text NOT NULL);
CREATE TABLE portal.first_access_v1(name text PRIMARY KEY);
CREATE TABLE portal.vpn_history(name text NOT NULL,start bigint NOT NULL,model text NOT NULL,
 last bigint NOT NULL,PRIMARY KEY(name,start));
CREATE INDEX vpn_history_end ON portal.vpn_history(last DESC);
CREATE FUNCTION portal.clear_login() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF TG_TABLE_NAME='telegram' THEN
   DELETE FROM portal.bot_approval WHERE name=OLD.name OR uid=OLD.uid;
 ELSE
   DELETE FROM portal.first_access_v1 WHERE name=OLD.name;
   IF TG_OP='DELETE' OR OLD.pw IS DISTINCT FROM NEW.pw THEN
     DELETE FROM portal.bot_approval WHERE name=OLD.name;
   END IF;
 END IF;
 RETURN NULL;
END $$;
CREATE TRIGGER approval_link AFTER UPDATE OR DELETE ON lastvn.telegram
 FOR EACH ROW EXECUTE FUNCTION portal.clear_login();
CREATE TRIGGER first_access AFTER UPDATE OF pw,binding OR DELETE ON lastvn.accounts
 FOR EACH ROW EXECUTE FUNCTION portal.clear_login();
