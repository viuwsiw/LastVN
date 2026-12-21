"""Private Unix socket client for the five store tables only."""
import os
from contextlib import contextmanager
from pathlib import Path
from threading import BoundedSemaphore

slots = BoundedSemaphore(10)


class StoreDB:
    def __init__(self, conn):
        self.conn = conn

    def execute(self, sql, args=()):
        # Only parameterized static store SQL uses SQLite qmark placeholders.
        return self.conn.execute(sql.replace('?', '%s'), args)

    def __enter__(self):
        self.tx = self.conn.transaction()
        self.tx.__enter__()
        return self

    def __exit__(self, *exc):
        return self.tx.__exit__(*exc)


def connect(password, socket, **opts):
    import psycopg
    return psycopg.connect(host=str(socket), dbname='lastvn_shop', user='shop_app',
        password=password, connect_timeout=3, autocommit=True, **opts)


@contextmanager
def database(local):
    socket = os.environ.get('LASTVN_SHOP_SOCKET')
    if not socket:
        if Path("/opt/lastvn-shop-pg/enabled").exists():
            raise RuntimeError("Missing shop socket configuration")
        yield local
        return
    from psycopg.rows import dict_row
    filename = Path(os.environ['CREDENTIALS_DIRECTORY'])/'shop.pg'
    if not slots.acquire(timeout=2):
        raise TimeoutError('shop busy')
    try:
        with connect(filename.read_text().strip(), socket, row_factory=dict_row) as conn:
            yield StoreDB(conn)
    finally:
        slots.release()
