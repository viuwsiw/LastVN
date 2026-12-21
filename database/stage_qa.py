"""Integration with a synthetic DE portal and a disposable PG17 project."""
import stage as s
import unified
import migrate as m
import qa, tempfile, subprocess as sp, secrets,sys,sqlite3
from pathlib import Path
from contextlib import closing


def run():
    project='stageqa-'+secrets.token_hex(6)
    sys.path.insert(0,str(Path(sys.argv[1]).resolve()))
    import portal, store
    with tempfile.TemporaryDirectory() as d:
        folder=Path(d)
        qa.fixture(folder)
        portal.DATA=folder/'var/lib/lastvn-portal'
        portal.init()
        with closing(portal.connect()) as db,db:
            db.execute("INSERT INTO shop_orders VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                ('AA0123',1,'new','Тест · Plus',1299,'new','qa@example.org',store.VERSION,store.VERSION,'ticket',5500000000,'new',2))
            store.records.save(db,'AA0123',1,dict(account='new',consent=store.VERSION,terms=store.VERSION,register='yes'))
            db.execute("INSERT INTO shop_log VALUES(88,'AA0123',1,?,1)",("строка\n⭐",))
            db.execute("INSERT INTO shop_queue VALUES(72,'AA0123','mail','',1,23)")
            db.execute("INSERT INTO shop_reply VALUES(5500000000,42,'AA0123',444)")
            db.execute("INSERT INTO sessions VALUES('active','demo',200)")
            db.execute("INSERT INTO bot_approval VALUES('req','abc','demo',123,200,'OK')")
            db.execute("INSERT INTO portal_visits(id,ts,city) VALUES(14,32,'München')")
            db.execute("INSERT INTO session_context(sid) VALUES('active')")
        history=folder/s.HISTORY
        history.parent.mkdir(parents=True)
        with closing(sqlite3.connect(history)) as db,db:
            db.execute('CREATE TABLE sessions(name,start,model,last)')
            db.execute("INSERT INTO sessions VALUES('demo',1,'test',2)")
        try:
            sp.run(m.compose('up','-d','--wait',project=project),check=True)
            m.sql(m.transaction(m.snapshot(folder)),project)
            unified.receipts(folder)
            candidate=s.stage(folder,project)
            unified.permissions(project,candidate)
            unified.dump_check(project,candidate,folder)
            assert not unified.changed(folder,folder)
            m.PROJECT=project
            assert m.pg_read(candidate=True)==m.snapshot(folder)
            assert m.pg_read()==m.snapshot(folder)
            def q(sql):
                return m.sql(sql,project,candidate)
            assert q("INSERT INTO portal.shop_log(oid,staff,body,ts) VALUES ('AA0123',0,'test',2) RETURNING n")=='89'
            assert q("INSERT INTO portal.shop_queue(oid,kind) VALUES ('AA0123','mail') RETURNING n")=='73'
            assert q("SELECT receipt::jsonb->'checks'->'register'->>'checked' FROM portal.shop_receipts")=='true'
            assert q('INSERT INTO portal.portal_visits(ts) VALUES(33) RETURNING id')=='15'
            assert q('SELECT count(*) FROM portal.bot_approval')=='1'
            q("UPDATE lastvn.accounts SET pw=decode('abcdef','hex') WHERE name='demo'")
            assert q('SELECT count(*) FROM portal.bot_approval')=='0'
            assert q('SELECT count(*) FROM portal.sessions')=='0'
            assert q('SELECT count(*) FROM portal.vpn_history')=='1'
            assert m.sql("SELECT to_regnamespace('portal') IS NULL",project)=='t'
            q("BEGIN; SET LOCAL ROLE lv_vpn; UPDATE lastvn.traffic SET uploaded=uploaded+1 WHERE name='demo'; ROLLBACK;")
            assert q("SET ROLE lv_store; SELECT count(*) FROM portal.shop_orders")=='1'
            with closing(portal.connect()) as db,db:
                db.execute("UPDATE shop_receipts SET receipt=replace(receipt,'true','false')")
            try:
                unified.receipts(folder)
            except ValueError:
                pass
            else:
                raise AssertionError('changed receipt accepted')
            print('QA_STAGE_OK')
        finally:
            sp.run(m.compose('down','-v',project=project),check=True)


if __name__=='__main__':
    run()
