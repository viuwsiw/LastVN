"""Run as DE admin. No customer fields or credentials are output."""
import os, sys, time, statistics, contextlib, socket
from pathlib import Path
src=Path(sys.argv[1]).resolve()
sys.path[:0]=[str(src),'/opt/lastvn-portal']
import pg_accounts
import stats_cache as cache
if (src/'visits_new.py').exists():
    import visits_new as visits
else:
    import visits

def run(db):
    n=0
    execute=db.execute
    def meter(sql,*args):
        nonlocal n
        assert sql.strip().upper().startswith('SELECT')
        n+=1
        return execute(sql,*args)
    db.execute=meter
    value=visits._stats(db)
    assert n==4 and cache.valid(value,visits.day(time.time()))
    n=0
    assert visits.stats(db)==value
    for func in (visits._stats,cache.read_totals,visits.stats):
        n=0
        times=[]
        for i in range(40):
            before=time.perf_counter_ns()
            v=func(db)
            times.append((time.perf_counter_ns()-before)/1e6)
            assert v==value
        print(func.__name__, 'SQL',n,'P50_MS',round(statistics.median(times),3),
              'P95_MS',round(sorted(times)[37],3))
        if func==visits.stats:
            assert n<=4
    with db:
        n=0
        assert visits.stats(db)==value and n==4
    cache.SOCKET='/run/lastvn-no-such-socket'
    n=0
    assert visits.stats(db)==value and n==1
    print('TRANSACTION_AND_OFFLINE_OK')

with contextlib.closing(pg_accounts.AccountDB()) as db:
    db.execute("SET default_transaction_read_only = on")
    db.execute("SET statement_timeout = '2s'")
    run(db)
