"""Integration check using an isolated, disposable PostgreSQL fixture."""
import secrets
import subprocess as sp
import tempfile
from pathlib import Path
import migrate as m
from qa import fixture


def run():
    project='audit-'+secrets.token_hex(8)
    m.PROJECT=project
    try:
        sp.run(m.compose('up','-d','--wait','--wait-timeout','60',project=project),check=True)
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            fixture(root)
            data=m.snapshot(root)
            m.sql(m.transaction(data),project)
            copy=m.pg_read()
            assert m.compare_pg(data,copy,data)=='PG_SHADOW_MATCH'
            data['traffic'][0][1]+=100
            assert m.compare_pg(data,copy,data).endswith('TRAFFIC_BEHIND')
            data['limits'][0][2]=10
            assert m.compare_pg(data,copy,data)=='PG_STATIC_DIFF limits'
            assert m.pg_read()==copy
            assert m.direction({'bytes':0,'drops':1},{'bytes':125000000,'ceil':125000000,'drops':3},10)==(100,1000,2)
            print('AUDIT_OK')
    finally:
        sp.run(m.compose('down','-v',project=project),check=True)


if __name__=='__main__':
    run()
