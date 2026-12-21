"""Rehearse the portal schema in the temporary QA database only."""
import json
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch
from contextlib import closing

HERE=Path(__file__).resolve().parent


def rehearse(query):
    sys.path.insert(0,str(HERE.parent/'portal'))
    import portal
    with tempfile.TemporaryDirectory() as d,patch.object(portal,'DATA',Path(d)):
        portal.init()
        with closing(portal.connect()) as db:
            cols={name:[x[1] for x in db.execute('pragma table_info('+name+')')]
                  for name, in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    query('BEGIN;'+(HERE/'portal.sql').read_text()+(HERE/'extra.sql').read_text()+'COMMIT;')
    pg=json.loads(query("""SELECT json_object_agg(table_name,columns) FROM (
        SELECT table_name,json_agg(column_name ORDER BY ordinal_position) AS columns
        FROM information_schema.columns WHERE table_schema='portal' GROUP BY table_name) s"""))
    pg.pop('vpn_history')
    assert cols==pg
    query("""BEGIN;
        INSERT INTO portal.sessions VALUES ('a','demo',100),('b','demo',110),('c','other',120);
        INSERT INTO portal.session_context(sid) VALUES ('a'),('b'),('c');
        INSERT INTO portal.tg_admin VALUES ('a',5500000000,100);
        INSERT INTO portal.challenges(id,purpose,name,scope) VALUES
          ('x','bind','demo','a'),('y','reset','demo',NULL),('z','bind','other','c');
        INSERT INTO portal.tg_codes VALUES (5500000000,'example',100);
        COMMIT;""")
    counts="""SELECT (SELECT count(*) FROM portal.sessions),
        (SELECT count(*) FROM portal.session_context),(SELECT count(*) FROM portal.tg_admin),
        (SELECT count(*) FROM portal.challenges),(SELECT count(*) FROM portal.tg_codes)"""
    change="""UPDATE portal.users SET pw=decode(repeat('ab',32),'hex'),
              salt=decode(repeat('cd',16),'hex') WHERE name='demo';"""
    original=query("SELECT encode(pw,'hex') FROM portal.users WHERE name='demo'")
    try:
        query("BEGIN;"+change+"INSERT INTO portal.sessions VALUES ('c','demo',130);COMMIT;")
    except RuntimeError:
        pass
    else:
        raise AssertionError('duplicate session not rejected')
    assert query(counts)=='3|3|1|3|1'
    assert query("SELECT encode(pw,'hex') FROM portal.users WHERE name='demo'")==original
    query('BEGIN;'+change+"INSERT INTO portal.sessions VALUES ('new','demo',140); COMMIT;")
    assert query(counts)=='2|1|0|1|0'
    assert query("SELECT string_agg(id,',' ORDER BY id) FROM portal.sessions")=='c,new'
    assert query("SELECT id FROM portal.challenges")=='z'
    assert query("SELECT sid FROM portal.session_context")=='c'
    print('PORTAL',len(cols),'RELATIONS PASSWORD REVOKE ISOLATION ROLLBACK OK')
