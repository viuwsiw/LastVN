"""Serialized absolute counters for the LastOS DE meter."""
import atexit
import threading


def write(db, rows):
    names, down, up = map(list, zip(*rows))
    db.execute("""INSERT INTO lastvn.identities SELECT unnest(%s::text[])
                  ON CONFLICT DO NOTHING""", (names,))
    db.execute("""INSERT INTO lastvn.traffic AS t(name,downloaded,uploaded)
                  SELECT * FROM unnest(%s::text[], %s::bigint[], %s::bigint[])
                  ON CONFLICT(name) DO UPDATE SET downloaded=excluded.downloaded,
                    uploaded=excluded.uploaded WHERE (t.downloaded,t.uploaded)
                    IS DISTINCT FROM (excluded.downloaded,excluded.uploaded)""", (names, down, up))


class MeterWriter:
    def __init__(self, connector):
        self.connect = connector
        self.db = None
        self.lock = threading.Lock()

    def close(self):
        if self.db is not None:
            self.db.close()
            self.db = None

    def __call__(self, cache):
        with self.lock:
            rows = cache.execute("SELECT nick,d,u FROM vpn_outbox").fetchall()
            if not rows:
                return
            try:
                if self.db is None or self.db.closed:
                    self.db = self.connect("vpn_meter")
                with self.db.transaction():
                    write(self.db, rows)
            except BaseException:
                self.close()
                raise
            # A newer value can arrive while waiting for the PostgreSQL commit.
            with cache:
                cache.executemany("DELETE FROM vpn_outbox WHERE nick=? AND d IS ? AND u IS ?", rows)
