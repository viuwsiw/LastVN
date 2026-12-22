"""Run only against a fresh disposable database created by pgserver."""
import os,sys,sqlite3,tempfile,json,runpy,asyncio
from pathlib import Path
from unittest.mock import patch as mock
import pgserver,psycopg
import vpn_store as v
import patch
HERE=Path(__file__).parent.resolve()
sys.path.insert(0,str(HERE.parents[1]/'qos'))
with tempfile.TemporaryDirectory() as work:
    root=Path(work)
    server=pgserver.get_server(root/'pg')
    try:
        uri=server.get_uri()
        with psycopg.connect(uri,autocommit=True) as db:
            db.execute('CREATE DATABASE lastvn_accounts')
        def conn(role):
            db=psycopg.connect(uri,dbname='lastvn_accounts')
            db.execute('SET ROLE '+role)
            db.commit()
            return db
        v.connect=conn
        with conn('postgres') as db:
            db.execute((HERE.parent/'schema.sql').read_text())
            db.execute('CREATE ROLE vpn_meter;CREATE ROLE vpn_control;CREATE ROLE vpn_reader; CREATE TABLE lastvn.shadow_status(checked timestamptz)')
            db.execute((HERE/'roles.sql').read_text())
            db.execute((HERE/'guard.sql').read_text())
        v.ROOT=root
        paths=[root/p for p in ['etc/lastos-limits.json','usr/local/etc/xray/lastvn.tokens']]
        for p in paths:p.parent.mkdir(parents=True)
        paths[0].write_text('{"a":{"quota":20,"mbps":0,"port":16100,"extra":"preserved"}}')
        paths[1].write_text('a '+'a'*32)
        with conn('vpn_control') as db:v.write_policy(db,*v.files())
        assert v.active('a','a'*32)
        assert v.read_catalog()[:2]==v.files()
        with v.control():paths[0].write_text(paths[0].read_text().replace('20','30'))
        assert v.counters('a')==(0,0,30,0)
        s=patch.pg('lastos-limits',(patch.ROOT/'lastos-limits.py').read_text())
        env={'__name__':'fixture'}
        exec(s,env)
        cache=sqlite3.connect(root/'cache')
        cache.execute('CREATE TABLE usage(nick TEXT PRIMARY KEY,bytes INTEGER)')
        cache.execute(env['UPLOAD_SCHEMA'])
        settings=v.boot(cache)['a']
        m=env['Meter']('a',settings,cache)
        m.uploaded=16
        m.used=14
        with mock.object(v,'connect',side_effect=psycopg.OperationalError()):
            env['flush_usage'](cache,[m])
        assert cache.execute('select count(*) from vpn_outbox').fetchone()==(1,)
        v.boot(cache)
        assert v.counters('a')==(14,16,30,0)
        assert env['Meter']('a',settings,cache).exhausted()
        m.apply(dict(settings,reset_usage=True))
        v.replay(cache)
        assert v.counters('a')==(0,0,30,0)
        cache.close()
        with v.control():paths[1].write_text('')
        assert not v.active('a','a'*32)
        for role,query in [('vpn_meter','SELECT token FROM lastvn.subscriptions'),('vpn_reader','DELETE FROM lastvn.limits'),('postgres','UPDATE lastvn.shadow_status SET checked=now()')]:
            try:
                with conn(role) as db:db.execute(query)
            except (psycopg.errors.InsufficientPrivilege,psycopg.errors.RaiseException):pass
            else:raise AssertionError(role)
        print('PG_CONTROL_REVOKE_DUPLEX_RECOVERY_ISOLATION_OK')
    finally:server.cleanup()
