-- Installed once per lab database by the bridge. The generation changes even
-- when the same user is updated twice before the previous batch is acknowledged.
CREATE TABLE public.sync_pending (
    name text PRIMARY KEY,
    generation bigserial NOT NULL
);
CREATE INDEX sync_pending_order ON public.sync_pending (generation);

CREATE FUNCTION public.mark_pending() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO public.sync_pending(name) VALUES (NEW.name)
    ON CONFLICT(name) DO UPDATE SET generation = excluded.generation;
    RETURN NULL;
END;
$$;

DO $$
BEGIN
    IF to_regclass('public.route') IS NOT NULL THEN
        CREATE TRIGGER push_route AFTER INSERT OR UPDATE ON route
            FOR EACH ROW EXECUTE FUNCTION mark_pending();
        CREATE TRIGGER push_limits AFTER INSERT OR UPDATE ON lastvn.limits
            FOR EACH ROW EXECUTE FUNCTION mark_pending();
        CREATE TRIGGER push_access AFTER INSERT OR UPDATE ON lastvn.subscriptions
            FOR EACH ROW EXECUTE FUNCTION mark_pending();
        CREATE TRIGGER push_bytes AFTER INSERT OR UPDATE ON lastvn.traffic
            FOR EACH ROW WHEN (current_setting('lab.sync',true) IS DISTINCT FROM 'yes')
            EXECUTE FUNCTION mark_pending();
        INSERT INTO sync_pending(name) SELECT name FROM route;
    ELSE
        CREATE TRIGGER return_bytes AFTER UPDATE OF downloaded,uploaded ON mirror
            FOR EACH ROW WHEN (current_setting('lab.sync',true) IS DISTINCT FROM 'yes'
                AND (OLD.downloaded,OLD.uploaded) IS DISTINCT FROM (NEW.downloaded,NEW.uploaded))
            EXECUTE FUNCTION mark_pending();
        CREATE INDEX mirror_lease ON mirror(expires) WHERE enabled;
        INSERT INTO sync_pending(name) SELECT name FROM mirror WHERE enabled;
    END IF;
END;
$$;
