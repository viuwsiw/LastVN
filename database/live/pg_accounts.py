"""Portal-only connection. No automatic fallback to the frozen SQLite copy."""
import os,re,sys,sqlite3
from decimal import Decimal
from pathlib import Path
from threading import BoundedSemaphore
sys.path.insert(0,'/opt/lastvn-shop-pg/vendor')
import psycopg

slots=BoundedSemaphore(6)

class Row(tuple):
    def keys(self):
        return self.names
    def __getitem__(self,key):
        return super().__getitem__(self.names.index(key) if isinstance(key,str) else key)

def rows(cursor):
    names=tuple(c.name for c in cursor.description or ())
    def make(values):
        row=Row(int(v) if isinstance(v,Decimal) else v for v in values)
        row.names=names
        return row
    return make

upserts={'tg_codes':'(uid) DO UPDATE SET secret=excluded.secret,expires=excluded.expires',
         'tg_admin':'(sid) DO UPDATE SET uid=excluded.uid,expires=excluded.expires',
         'portal_prompt':'(uid) DO UPDATE SET expires=excluded.expires',
         'portal_presence':'(browser) DO UPDATE SET last=excluded.last'}

def statement(sql):
    sql=sql.strip()
    if sql=='BEGIN IMMEDIATE':
        return 'SELECT pg_advisory_xact_lock(917440)'
    if sql.startswith('INSERT OR REPLACE INTO '):
        sql=sql.replace('INSERT OR REPLACE','INSERT',1)
        sql+=' ON CONFLICT '+upserts[sql.split()[2]]
    if sql.startswith('INSERT OR IGNORE INTO '):
        sql=sql.replace('INSERT OR IGNORE','INSERT',1)+' ON CONFLICT DO NOTHING'
    sql=re.sub(r'((?:u\.)?mail)=\? COLLATE NOCASE|\b(target)=\?',lambda m:'lower('+(m[1] or m[2])+')=lower(?)',sql)
    if 'ON CONFLICT' in sql:
        for col in ('count','n','logins','visits','browsers'):
            sql=sql.replace(f'{col}={col}+',f'{col}={sql.split()[2].split("(")[0]}.{col}+')
    return sql.replace('%','%%').replace('?','%s')

class AccountDB:
    def __init__(self):
        if not slots.acquire(timeout=3): raise sqlite3.OperationalError('Portal busy')
        try:
            secret=Path(os.environ.get('CREDENTIALS_DIRECTORY','/etc/lastvn-accounts'))/'accounts.pg'
            self.conn=psycopg.connect(host='/var/lib/lastvn-shop-socket',dbname='lastvn_accounts',
                user='account_app',password=secret.read_text().strip(),connect_timeout=3,
                autocommit=True,row_factory=rows)
            self.stack=[]
        except BaseException as e:
            slots.release()
            if isinstance(e,(OSError,psycopg.Error)): raise sqlite3.OperationalError('Portal connection unavailable') from None
            raise
    def __enter__(self):
        tx=self.conn.transaction()
        tx.__enter__()
        self.stack.append(tx)
        return self
    def __exit__(self,*args):
        return self.stack.pop().__exit__(*args)
    def close(self):
        if self.conn is not None:
            self.conn.close()
            self.conn=None
            slots.release()
    def execute(self,sql,params=()):
        if sql.strip()=='BEGIN IMMEDIATE' and not self.stack:
            raise RuntimeError('Expected a transaction')
        try:
            return self.conn.execute(statement(sql),params)
        except psycopg.IntegrityError:
            raise sqlite3.IntegrityError('Account constraint failed') from None
        except psycopg.Error as error:
            raise sqlite3.OperationalError('PostgreSQL '+str(error.sqlstate)) from None
