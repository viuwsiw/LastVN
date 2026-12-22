"""LastVN optional RU entry for the existing DE mtg v2.3.0 secret."""
import asyncio
import fcntl
import json
import os
from pathlib import Path
import re
import socket
import subprocess as sp
import sys
import tempfile
import time
import tomllib

RU = '193.233.250.22'
R, D = 'fd42:4c56:72::1', 'fd42:4c56:72::3'
PORT, INTERNAL = 8443, 38443
NAME = 'lastvn-mtg-bridge'
UNIT = Path('/etc/systemd/system')/(NAME+'.service')
APP = Path('/opt')/NAME
SCRIPT = APP/'bridge.py'
CONF = Path('/etc/mtg.toml')
MTG = '/usr/local/bin/mtg'
RUN = Path('/run')/NAME


def require(ok, msg):
    if not ok:
        raise RuntimeError(msg)


def config(path):
    data = tomllib.loads(path.read_text())
    require(set(data)=={'secret','bind-to'} and data['bind-to']=='0.0.0.0:8443',
            'CUSTOM_CONFIG_PRESERVED')
    require(re.fullmatch('ee[0-9a-fA-F]{32}(?:[0-9a-fA-F]{2}){1,253}',data['secret']),
            'EXPECTED_FULL_EE_SECRET')
    return data


def render(path):
    # Reuse the complete secret, including the original domain bytes.
    data = config(path)
    return ('secret = '+json.dumps(data['secret'])+'\n'
            f'bind-to = "[{D}]:{INTERNAL}"\n'
            'proxy-protocol-listener = true\nprefer-ip = "prefer-ipv4"\n')


def link(path, host=RU):
    return f"https://t.me/proxy?server={host}&port={PORT}&secret="+config(path)['secret']


def display(url):
    print(url,flush=True)
    try:
        import qrcode
        qr = qrcode.QRCode(border=4)
        qr.add_data(url)
        qr.make(fit=True)
        qr.print_ascii(invert=True)
    except (ImportError,UnicodeError):
        pass


async def pump(reader, writer):
    while chunk := await asyncio.wait_for(reader.read(65536), 900):
        writer.write(chunk)
        await writer.drain()
    writer.write_eof()


async def relay(reader, writer):
    backend = None
    jobs = []
    try:
        ip, port = writer.get_extra_info('peername')
        remote, backend = await asyncio.wait_for(
            asyncio.open_connection(D, INTERNAL, local_addr=(R,0)), 6)
        backend.write(f'PROXY TCP4 {ip} {RU} {port} {PORT}\r\n'.encode())
        await backend.drain()
        jobs = [asyncio.create_task(pump(reader,backend)),
                asyncio.create_task(pump(remote,writer))]
        await asyncio.gather(*jobs)
    except (OSError,TimeoutError,ValueError):
        pass
    finally:
        for task in jobs:
            task.cancel()
        for stream in (writer,backend):
            if stream:
                stream.close()


async def serve():
    active = set()

    def accept(reader,writer):
        if len(active)>=512:
            writer.close()
            return
        task = asyncio.create_task(relay(reader,writer))
        active.add(task)
        task.add_done_callback(active.discard)

    async with await asyncio.start_server(accept,RU,PORT) as server:
        await server.serve_forever()


def unit(role):
    cmd = f'/usr/bin/python3 -IB {SCRIPT}'
    if role=='de':
        start = f"""LoadCredential=mtg.toml:{CONF}
RuntimeDirectory={NAME}
RuntimeDirectoryMode=0700
ExecStartPre={cmd} _config
ExecStart={MTG} run {RUN}/private.toml
# Block other sources on the dedicated listener only.
ExecStartPre=+/usr/sbin/ip6tables -w 5 -I INPUT ! -i lv-ru6 -d {D}/128 -p tcp --dport {INTERNAL} -m comment --comment {NAME} -j DROP
ExecStopPost=-+/usr/sbin/ip6tables -w 5 -D INPUT ! -i lv-ru6 -d {D}/128 -p tcp --dport {INTERNAL} -m comment --comment {NAME} -j DROP"""
    else:
        start = f'ExecStart={cmd} _serve'
    return f"""[Unit]
Description=LastVN MTProto bridge {role}
After=network-online.target wg-quick@lv-ru6.service
Requires=wg-quick@lv-ru6.service
[Service]
DynamicUser=yes
ProtectHome=yes
NoNewPrivileges=yes
UMask=0077
LimitNOFILE=4096
Restart=on-failure
RestartSec=10
{start}
[Install]
WantedBy=multi-user.target
"""


def run(*args):
    return sp.check_output(args,timeout=30,text=True).strip()


def preflight(role):
    local, peer = (D,R) if role=='de' else (R,D)
    route = run('ip','-6','route','get',peer)
    require('dev lv-ru6 ' in route and 'src '+local in route,'WIREGUARD_ROUTE_REQUIRED')
    peers = run('wg','show','lv-ru6','allowed-ips').splitlines()
    require(any(line.split()[1:]==[peer+'/128'] for line in peers),'WG_PEER_REQUIRED')
    if role=='de':
        require(len(peers)==1,'CHECK_WG_PEERS')
        config(CONF)
        require(run(MTG,'--version').startswith('2.3.0 '),'MTG_VERSION')
        require(Path('/usr/sbin/ip6tables').is_file(),'IP6TABLES_REQUIRED')
    else:
        require(' '+RU+'/' in run('ip','-4','-o','addr'),'RU_ADDRESS_REQUIRED')
        with socket.create_connection((D,INTERNAL),timeout=5,source_address=(R,0)):
            pass


def check(role):
    port = INTERNAL if role=='de' else PORT
    pid = run('systemctl','show',UNIT.name,'-p','MainPID','--value')
    require(int(pid)>0 and 'pid='+pid+',' in run('ss','-Hlnpt',f'sport = :{port}'),
            'LISTENER_MISSING')
    print(role.upper(),'LISTEN_OK',port)


def write(path, content, mode):
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as tmp:
        tmp.write(content)
        os.fchmod(tmp.fileno(),mode)
    os.replace(tmp.name,path)


def rollback(role):
    require(not UNIT.is_symlink() and UNIT.read_text()==unit(role),'UNKNOWN_UNIT')
    run('systemctl','disable','--now',UNIT.name)
    UNIT.unlink()
    run('systemctl','daemon-reload')
    print('BRIDGE_REMOVED')


def apply(role):
    preflight(role)
    source = Path(__file__).read_bytes()
    APP.mkdir(mode=0o755,exist_ok=True)
    require(not APP.is_symlink() and APP.stat().st_uid==0 and not APP.stat().st_mode & 0o022,
            'UNSAFE_DIRECTORY')
    os.chmod(APP,0o755)
    require(not SCRIPT.is_symlink() and (not SCRIPT.exists() or SCRIPT.read_bytes()==source),
            'OTHER_VERSION')
    require(not UNIT.is_symlink(),'OTHER_UNIT')
    if UNIT.exists():
        require(UNIT.read_text()==unit(role) and SCRIPT.read_bytes()==source,'OTHER_UNIT')
        return check(role)
    state = sp.run(['systemctl','show',UNIT.name,'-p','LoadState','--value'],
                   capture_output=True,text=True,timeout=10)
    require(not UNIT.is_symlink() and state.returncode in (0,4)
            and state.stdout.strip()=='not-found','OTHER_UNIT')
    port = INTERNAL if role=='de' else PORT
    require(not run('ss','-Hlnpt',f'sport = :{port}'),'PORT_BUSY')
    write(SCRIPT,source,0o755)
    write(UNIT,unit(role).encode(),0o644)
    try:
        run('systemctl','daemon-reload')
        run('systemctl','enable','--now',UNIT.name)
        for attempt in range(25):
            time.sleep(1)
            try:
                check(role)
                return
            except RuntimeError:
                if attempt==24:
                    raise
    except BaseException:
        rollback(role)
        raise


def main(args):
    os.umask(0o077)
    if args==['_serve']:
        return asyncio.run(serve())
    if args==['_config']:
        return write(RUN/'private.toml',render(Path(os.environ['CREDENTIALS_DIRECTORY'])/'mtg.toml').encode(),0o600)
    require(os.geteuid()==0,'ROOT_REQUIRED')
    require(len(args)==2 and args[0] in ('de','ru'),'de|ru apply|status|rollback')
    role, action = args
    with open('/run/lock/'+NAME+'.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if args==['de','direct']:
            require(Path('/etc/lastvn-central-de').is_file(),'DE_ONLY')
            display(link(CONF,'92.243.74.67'))
        elif args==['de','link']:
            check(role)
            pid = run('systemctl','show',UNIT.name,'-p','MainPID','--value')
            current = Path('/proc')/pid/'root'/str(RUN).lstrip('/')/'private.toml'
            require(current.read_text()==render(CONF),'CONFIG_CHANGED')
            display(link(CONF))
        else:
            require(action in ('apply','status','rollback'),'UNKNOWN_ACTION')
            {'apply':apply,'status':check,'rollback':rollback}[action](role)


if __name__=='__main__':
    try:
        main(sys.argv[1:])
    except Exception as exc:
        sys.exit('STOPPED '+(str(exc) if isinstance(exc,RuntimeError) else type(exc).__name__))
