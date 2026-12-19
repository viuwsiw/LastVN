"""Install the owner-only sessions menu on the embedded DE portal."""
import fcntl
import hashlib
import os
from pathlib import Path
import shutil
import subprocess as sp
import tempfile
import time

APP = Path('/opt/lastvn-portal')
MODULE = APP/'vpn_sessions.py'
SUB = Path('/usr/local/sbin/lastos-subscriptions')
NG = Path('/etc/nginx/conf.d')
BASE = 'https://raw.githubusercontent.com/viuwsiw/LastVN/570e83d2320b65af724bab3baccfb4d8048f6359/portal/'
HASHES = {
    'vpn_sessions.py':'e10aa7f5963e530b5d17ac615a94aeaee7abebe69221fe6689746b92c3149e47',
    'policy_ui.py':'5c31de4bb64de2d329fcec5a6f3f914c046ce44a5aca005b756224d387efee18',
    'policy.html':'59c65e1136c3cabd269ea604e1aa21d7657db8f8c9f9fe54ef85b6203d747e00',
}
OLD = 'e6148e1b5cc7c3456751fea7ab38bb4873bf29cd01d501613d5537accbaa956e'
DROP = Path('/etc/systemd/system/lastvn-data.service.d/70-lastvn-history.conf')
HOOK = '''        if CENTRAL_DE and self.command == "GET":
            # Never wait for the optional local observer or send the bearer token.
            try:
                import hashlib, socket
                hwid = (self.headers.get("X-LastVN-Hwid") or self.headers.get("X-LastVN-ID", ""))[:256]
                device_key = hashlib.sha256((token + ":" + hwid).encode()).hexdigest() if hwid else ""
                event = [hashlib.sha256(token.encode()).hexdigest(), int(time.time()),
                         self.headers.get("X-LastVN-Address", "")[:64],
                         self.headers.get("X-LastVN-Model", "")[:100],
                         self.headers.get("User-Agent", "")[:512], device_key,
                         self.headers.get("X-LastVN-OS", "")[:48],
                         self.headers.get("X-LastVN-Version", "")[:48]]
                with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
                    sock.setblocking(False)
                    sock.sendto(json.dumps(event).encode(), "/run/lastvn-data/profile-event.sock")
            except OSError:
                pass

'''
SERVICES = ['lastvn-data', 'lastvn-portal', 'lastvn-subscription']


def replace(text, old, new):
    if new in text:
        return text
    if text.count(old)!=1:
        raise ValueError('VERSION_MISMATCH '+old[:60])
    return text.replace(old,new)


def fetch(name):
    data = sp.check_output(['curl','-q','-fsSL','--proto','=https','--proto-redir','=https',
                            '--max-time','60',BASE+name])
    if hashlib.sha256(data).hexdigest()!=HASHES[name]:
        raise ValueError('CHECKSUM '+name)
    return data.decode()


def prepare():
    from types import ModuleType
    ui = ModuleType('policy_ui')
    exec(compile(fetch('policy_ui.py'),'policy_ui.py','exec'),ui.__dict__)
    if MODULE.exists() and hashlib.sha256(MODULE.read_bytes()).hexdigest() not in (OLD,HASHES[MODULE.name]):
        raise ValueError('CUSTOM_MODULE')
    page, server, policy = APP/'index.html', APP/'portal.py', APP/'policy.html'
    out = {MODULE:fetch(MODULE.name), policy:fetch(policy.name),
           page:ui.page(page.read_text()), server:ui.backend(server.read_text()),
           DROP:'[Service]\nStateDirectory=lastvn-sessions\nStateDirectoryMode=0750\n'}
    for path in (DROP,policy):
        if path.exists() and path.read_text()!=out[path]:
            raise ValueError('CUSTOM_FILE '+str(path))
    bot = APP/'telegram_bot.py'
    anchor = "    rows += [[('Серверы','nodes')"
    out[bot] = replace(bot.read_text(),anchor,
        "    rows += [[('📶 Сессии VPN','m:sessions:0')], [('Серверы','nodes')")
    manager = APP/'manager.py'
    before = manager.read_text().replace("op in ('sessions','devices')", "op in ('sessions','devices','history')")
    out[manager] = replace(before,'    data = a.catalog()',"""    if op in ('sessions','devices','history') and callback and re.fullmatch(r'[0-9]{1,6}',key):
        import vpn_sessions
        return vpn_sessions.report(int(key), op)
    data = a.catalog()""")
    sync = APP/'sync.py'
    if 'policy = json.loads(' not in sync.read_text() or 'result[name]' not in sync.read_text():
        raise ValueError('UNKNOWN_SYNC')
    out[sync] = replace(sync.read_text(),'    tmp.replace(SNAP)',"""    tmp.replace(SNAP)
    import vpn_sessions
    vpn_sessions.publish(result, policy)""")
    source = SUB.read_text()
    if 'token, split = match.groups()' not in source or 'self.answer(200, profile,' not in source:
        raise ValueError('UNKNOWN_SUBSCRIPTION_HANDLER')
    out[SUB] = replace(source,'    do_HEAD = do_GET',HOOK+'    do_HEAD = do_GET')
    sites = 0
    for site in [NG/'lastvn-domain.conf',NG/'lastvn-domain-direct.conf']:
        if not site.exists():
            continue
        text = site.read_text()
        if 'unix:/run/lastvn-subscription/http.sock' not in text:
            continue
        head, sep, body = text.partition('location ^~ /sub/ {')
        block, end, tail = body.partition('proxy_pass http://unix:/run/lastvn-subscription/http.sock')
        if not sep or not end or 'proxy_pass_request_headers off;' not in block or 'server_name lastvn.ru;' not in text:
            raise ValueError('UNKNOWN_SITE '+site.name)
        addr = '$proxy_protocol_addr' if 'ssl proxy_protocol' in head else '$remote_addr'
        anchor = '        proxy_set_header User-Agent $http_user_agent;'
        fields = [('Address',addr), ('Model','$http_x_device_model'), ('Hwid','$http_x_hwid'),
                  ('ID','$http_x_device_id'), ('OS','$http_x_device_os'), ('Version','$http_x_ver_os')]
        headers = ''.join(f'\n        proxy_set_header X-LastVN-{k} {v};' for k,v in fields)
        if 'X-LastVN-' in block and headers not in block:
            raise ValueError('CUSTOM_HEADERS')
        out[site] = ui.routes(head+sep+replace(block,anchor,anchor+headers)+end+tail)
        sites += 1
    if not sites or not (APP/'city.mmdb').is_file():
        raise ValueError('MISSING_SUB_SITE_OR_CITY_DB')
    for path,text in out.items():
        if path.is_symlink() or (path.exists() and path.stat().st_uid):
            raise ValueError('UNSAFE_FILE '+str(path))
        if path == SUB or path.suffix=='.py':
            compile(text,str(path),'exec')
    return {p:s for p,s in out.items() if not p.exists() or p.read_text()!=s}


def write(path,text):
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        f.write(text.encode())
        tmp = Path(f.name)
    try:
        if path.exists():
            st = path.stat()
            os.chown(tmp,st.st_uid,st.st_gid)
            tmp.chmod(st.st_mode & 0o777)
        else:
            tmp.chmod(0o644)
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


def reload_services():
    sp.run(['systemctl','daemon-reload'],check=True)
    sp.run(['systemctl','restart',*SERVICES],check=True)
    sp.run(['systemctl','reload','nginx'],check=True)


def apply():
    files = prepare()
    if not files:
        print('ALREADY_INSTALLED')
        return
    for unit in SERVICES+['nginx']:
        sp.run(['systemctl','is-active','--quiet',unit],check=True)
    backup = Path(tempfile.mkdtemp(prefix='lastvn-sessions-',dir='/root'))
    print('BACKUP',backup,flush=True)
    for p in files:
        if p.exists():
            shutil.copy2(p,backup/p.name)
    DROP.parent.mkdir(mode=0o755,exist_ok=True)
    changed = []
    started = False
    try:
        for path,text in files.items():
            write(path,text)
            changed.append(path)
        sp.run(['nginx','-t','-q'],check=True)
        started = True
        stamp = time.time_ns()
        reload_services()
        snap = Path('/run/lastvn-data/vpn-sessions.json')
        for _ in range(40):
            if (Path('/var/lib/lastvn-sessions/history.sqlite').is_file() and
                    snap.exists() and snap.stat().st_mtime_ns>=stamp and
                    Path('/run/lastvn-subscription/http.sock').is_socket() and
                    Path('/run/lastvn-portal/http.sock').is_socket()):
                print('VPN_HISTORY_POLICY_INSTALLED')
                return
            time.sleep(.5)
        raise RuntimeError('SERVICES_NOT_READY')
    except BaseException:
        for path in reversed(changed):
            original = backup/path.name
            if original.exists():
                write(path,original.read_text())
            else:
                path.unlink(missing_ok=True)
        if started:
            reload_services()
        raise


if __name__ == '__main__':
    if os.geteuid() or not Path('/etc/lastvn-central-de').is_file():
        raise SystemExit('DE_ROOT_ONLY')
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        apply()
