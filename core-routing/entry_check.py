"""Read-only DE entry tests. No account credentials or packet capture."""
import json
import re
import subprocess as sp
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import portal_route as route


def check(mode, base, origin):
    results = []
    for op in ('page', 'status', 'me', 'auth_key'):
        args = ['/']
        if op != 'page':
            args = ['-H', 'Origin: '+origin, '-H', 'Content-Type: application/json',
                    '-d', json.dumps(dict(op=op, detail='auth')), '/account/']
        url = origin + args.pop()
        p = sp.run(base+args+[url], capture_output=True)
        body, code = p.stdout[:-3], p.stdout[-3:]
        if code.isdigit() and code not in (b'000', b'200'):
            result = 'HTTP'+code.decode()
        elif p.returncode:
            result = 'curl'+str(p.returncode)
        elif op == 'page':
            result = 'OK' if body == route.PAGE.read_bytes() else 'DIFFERENT'
        else:
            try:
                data = json.loads(body)
            except ValueError:
                data = None
            result = 'INVALID'
            if isinstance(data, dict) and not data.get('error'):
                if op == 'status':
                    result = 'ru/de/auth/mail=' + ''.join(
                        '1' if data.get(k) is True else '0' if data.get(k) is False else '?'
                        for k in ('ru','de','auth','mail'))
                elif op == 'me' and data.get('screen') == 'login':
                    result = 'OK'
                elif op == 'auth_key' and data.get('public') and data.get('kid'):
                    result = 'OK'
        results.append(op+'='+result)
    print(mode, *results, flush=True)
    return results


def direct(port, target, ca=None):
    origin = 'https://lastvn.ru' + ('' if port == 443 else ':'+str(port))
    args = ['curl','-q','-fsS','--noproxy','*','--max-time','7','-w','%{http_code}',
            '--connect-to',f'lastvn.ru:{port}:127.0.0.1:{target}']
    if ca:
        args += ['--cacert',ca]
    return check('local-'+str(port),args,origin)


def sockets(tcp, unix):
    found = {}
    for line in tcp.splitlines():
        parts = line.split()
        cookie = re.search(r'\bsk:([\da-f]+)', line)
        if len(parts)<5 or parts[0]!='ESTAB' or not cookie:
            continue
        port = parts[3].rsplit(':',1)[-1]
        if port in ('443','19443'):
            found[cookie[1]] = port
        elif parts[4]=='127.0.0.1:29444':
            found[cookie[1]] = next((p for p in ('haproxy','xray') if '"'+p+'"' in line),'other')
    for line in unix.splitlines():
        parts = line.split()
        if len(parts)>5 and parts[1]=='ESTAB' and parts[4]=='/run/lastvn-portal/http.sock':
            found['unix-'+parts[5]] = 'api'
    return found


def sample():
    def read(*args):
        return sp.check_output(['ss',*args],text=True,timeout=3,stderr=sp.DEVNULL)
    return sockets(read('-Htanpe','( sport = :443 or sport = :19443 or dport = :29444 )'),
                   read('-Hxan','src /run/lastvn-portal/http.sock'))


def watch(label, seconds=30):
    input(label+' - press Enter when ready, then reload https://lastvn.ru/ twice (30s) ')
    before = sample()
    seen = {}
    end = time.monotonic()+seconds
    while time.monotonic()<end:
        for key, group in sample().items():
            if key not in before:
                seen[key] = group
        time.sleep(.2)
    counts = Counter(seen.values())
    print(label,'sampled new sockets',*(k+'='+str(counts[k]) for k in
          ('443','19443','haproxy','xray','other','api')),flush=True)


if __name__ == '__main__':
    if not route.PAGE.is_file():
        sys.exit('DE portal file missing')
    try:
        route.audit(inspect_only=True)
    except (OSError,ValueError,KeyError,SystemExit) as error:
        print('Route inspection incomplete',type(error).__name__)
    for port in (443,19443):
        direct(port,port)
    try:
        route.probe(route.de.XRAY,check=check)
    except (RuntimeError,OSError,sp.SubprocessError) as error:
        print('Isolated Xray failed',type(error).__name__)
    if sys.stdin.isatty():
        for label in ('VPN OFF','VPN ON'):
            watch(label)
    print('END_ENTRY_CHECK')
