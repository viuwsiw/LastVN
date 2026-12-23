ALTER TABLE portal.shop_plans ADD COLUMN oid text UNIQUE REFERENCES portal.shop_orders(id) ON DELETE CASCADE;
CREATE FUNCTION portal.shop_plan_change() RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER AS $$
BEGIN
 IF NEW.state='done' THEN
  UPDATE portal.shop_plans SET starts=now(),ends=now()+make_interval(months =>
    CASE WHEN sku IN ('new','renew') THEN 1 ELSE substring(sku FROM 3)::integer END)
    WHERE oid=NEW.id AND starts IS NULL;
 ELSIF NEW.state='cancel' THEN
  DELETE FROM portal.shop_plans WHERE oid=NEW.id AND starts IS NULL;
 END IF;
 RETURN NEW;
END $$;
GRANT DELETE ON portal.shop_plans TO shop_app;
CREATE TRIGGER shop_plan_change AFTER UPDATE OF state ON portal.shop_orders
 FOR EACH ROW WHEN (OLD.state IS DISTINCT FROM NEW.state) EXECUTE FUNCTION portal.shop_plan_change();
