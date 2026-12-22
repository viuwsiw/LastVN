"""Publish a minimal read-only snapshot for the unprivileged portal."""
import monitor
import json
import runpy
import sys
import time
from portal import Path, SNAP, DATA, connect, digest, LOGIN

def export():
    api = runpy.run_path('/usr/local/sbin/lastos-subscriptions')
    policy = json.loads(api['POLICY'].read_text())
    removed = Path('/etc/lastos-revoked.json')
    denied = set(json.loads(removed.read_text())) if removed.exists() else set()
    result = {}
    for line in api['TOKENS'].read_text().splitlines():
        if not line.strip():
            continue
        name,token = line.split()
        if not LOGIN.fullmatch(name) or not api['ROUTE'].fullmatch('/sub/'+token) or name in result:
            raise ValueError('Bad account record')
        used,uploaded,quota,rate = api['counters'](name)
        active = (name not in denied and not policy.get(name,{}).get('blocked')
                  and (api['PROFILES']/token).is_file())
        result[name] = dict(token=token,active=active,used=used,uploaded=uploaded,quota=quota,rate=rate)
    for name in denied:
        result[name] = dict(active=False,token='')
    tmp = SNAP.with_suffix('.tmp')
    tmp.write_text(json.dumps(result))
    tmp.chmod(0o640)
    tmp.replace(SNAP)
    import vpn_sessions
    vpn_sessions.publish(result, policy)
    return result

if __name__=='__main__':
    if sys.argv[1:]==['pending']:
        with connect() as db:
            for row in db.execute("SELECT name,coalesce(mail,'tg:'||uid) FROM users LEFT JOIN telegram USING(name) WHERE binding IS NULL ORDER BY name"):
                print(*row)
    elif len(sys.argv)>1:
        name,email = sys.argv[1:]
        from portal import catalog
        data = catalog()
        if not data.get(name,{}).get('active'):
            sys.exit('No active LastOS subscription for this login')
        with connect() as db:
            if not db.execute('UPDATE users SET binding=? WHERE name=? AND (mail=? OR name IN (SELECT name FROM telegram WHERE uid=?))',
                              (digest(data[name]['token']),name,email.lower(),int(email[3:]) if email.startswith('tg:') else -1)).rowcount:
                sys.exit('Verified login and contact do not match')
            db.execute('DELETE FROM sessions WHERE name=?',(name,))
        print('SUBSCRIPTION_LINKED')
    else:
        while True:
            export()
            try:
                monitor.publish()
            except OSError as exc:
                print('Monitor write failed',type(exc).__name__,flush=True)
            time.sleep(5)
