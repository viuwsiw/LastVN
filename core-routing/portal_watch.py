"""Sample only the DE portal's local TCP sockets. No request data or client IDs."""
import datetime
import subprocess
import time
from collections import Counter

PORT='127.0.0.1:29444'


def snapshot():
    output=subprocess.check_output(
        ['ss','-Htanp','( sport = :29444 or dport = :29444 )'],text=True,timeout=3)
    listening=False
    pairs={}
    for line in output.splitlines():
        parts=line.split(None,5)
        if len(parts)<5:
            continue
        state,local,peer=parts[0],parts[3],parts[4]
        if state=='LISTEN':
            listening |= local==PORT
            continue
        if PORT not in (local,peer):
            continue
        key=peer if local==PORT else local
        if not key.startswith('127.0.0.1:'):
            continue
        owner=pairs.get(key,'other')
        if peer==PORT:
            if '"xray"' in line:
                owner='xray'
            elif '"haproxy"' in line:
                owner='haproxy'
        pairs[key]=owner
    return listening,pairs


def watch(seconds=90):
    listening,before=snapshot()
    if not listening:
        raise SystemExit('PORTAL_LISTENER_NOT_FOUND')
    seen=set(before)
    events={}
    start=time.monotonic()
    print('START UTC',datetime.datetime.now(datetime.timezone.utc).strftime('%H:%M:%S'),
          'seconds',seconds,flush=True)
    while time.monotonic()-start<seconds:
        time.sleep(.15)
        listening,current=snapshot()
        if not listening:
            raise SystemExit('PORTAL_LISTENER_LOST')
        for key,owner in current.items():
            if key in seen:
                continue
            if key not in events:
                events[key]=[int(time.monotonic()-start),owner]
            elif owner!='other':
                events[key][1]=owner
    groups=Counter((sec,owner) for sec,owner in events.values())
    print('Elapsed_s Xray HAProxy Unknown')
    for sec in sorted({s for s,_ in groups}):
        print(sec,groups[sec,'xray'],groups[sec,'haproxy'],groups[sec,'other'])
    print('END_PORTAL_WATCH new TCP pairs',len(events))


if __name__=='__main__':
    watch()
