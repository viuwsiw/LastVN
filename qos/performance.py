"""Transactional update of the existing DE meter and active LastVN HQ."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
HQ = Path('/opt/lastvn-hq')
METER = Path('/usr/local/sbin/lastos-limits')
METRICS = HQ/'metrics.py'
PROFILE = HQ/'net_profile.py'
UNIT = Path('/etc/systemd/system/lastvn-perf.service')
BACK = Path('/root/lastvn-perf-v1')
NETWORK = b"""[Unit]
Description=LastVN DE TCP autotuning and RX steering
Wants=network-online.target
After=network-online.target systemd-sysctl.service

[Service]
Type=oneshot
RemainAfterExit=yes
UMask=0077
ExecStart=/usr/bin/python3 -IB /opt/lastvn-hq/net_profile.py start
ExecStop=/usr/bin/python3 -IB /opt/lastvn-hq/net_profile.py stop

[Install]
WantedBy=multi-user.target
"""


def digest(data):
    return hashlib.sha256(data).hexdigest()


def meter(source):
    # Preserve the installed accounting, half-close and quota implementations.
    start = source.find('    async def upload(self, reader, writer')
    if start < 0 or 'pending_yield = 0' in source:
        return source
    for size in (65536,131072):
        for progress in ('','            progress[0] += len(chunk)\n'):
            loop = (f'        while chunk := await reader.read({size}):\n'
                    '            writer.write(chunk)\n            self.uploaded += len(chunk)\n'
                    +progress+'            await writer.drain()\n        writer.write_eof()')
            if source.count(loop)==1 and source.partition(loop)[0].splitlines()[-1].startswith('    async def upload('):
                body = '        pending_yield = 0\n'+loop.replace('        writer.write_eof()', '''            pending_yield += len(chunk)
            if pending_yield >= 262144:
                pending_yield = 0
                await asyncio.sleep(0)
        writer.write_eof()''')
                result = source.replace(loop,body)
                compile(result,'meter','exec')
                return result
    return source


def system(*args):
    sp.run(['systemctl',*args],check=True,timeout=60)


def put(path,data):
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        f=Path(tmp)/'new'
        f.write_bytes(data)
        if path.exists():
            st = path.stat()
            os.chown(f,st.st_uid,st.st_gid)
            f.chmod(st.st_mode & 0o777)
        else:
            f.chmod(0o644)
        os.replace(f,path)


def restart(files):
    for path,service,ready in [(METER,'lastos-limits','/run/lastos-limits/control.sock'),
                               (METRICS,'lastvn-hq','/run/lastvn-hq/ready')]:
        if path in files:
            system('restart',service)
            for _ in range(60):
                if Path(ready).exists():
                    break
                time.sleep(.5)
            else:
                raise RuntimeError(service+' failed to initialise')
            system('is-active','--quiet',service)


READY = Path('/run/lastvn-hq/ready')


def hq_ready():
    return (READY.is_file() and sp.run(['systemctl','is-active','--quiet','lastvn-hq'],
                                      timeout=10).returncode == 0)


def preflight():
    # The daemon can keep its previous plan in RAM after a rejected config.
    # Check that the installed version can reconstruct the plan before stopping it.
    result = sp.run(['/usr/bin/python3','-B',str(HQ/'hq.py'),'check'],
                    capture_output=True,text=True,timeout=20)
    if result.returncode:
        report(result.stdout+'\n'+result.stderr)
        raise RuntimeError('HQ_PLAN_REJECTED')


def report(log):
    # Print categories, never raw config lines, UUIDs, addresses or account names.
    causes = {'Insufficient pool':'POOL_BUDGET','Uncovered VLESS':'ROUTE_POLICY',
              'Missing VLESS':'MISSING_ROUTE','Missing LastOS':'ACCOUNT_MISSING',
              'Active account mismatch':'ACCOUNT_MISMATCH','Foreign lo root':'LO_ROOT_BUSY',
              'Shared account port':'DUPLICATE_PORT','Unexpected outbound':'OUTBOUND_MISMATCH',
              'Operation not permitted':'PERMISSIONS','File exists':'TC_CONFLICT',
              'PermissionError':'FILE_PERMISSIONS','ModuleNotFoundError':'MISSING_MODULE',
              'JSONDecodeError':'INVALID_JSON','KeyError':'MISSING_FIELD',
              'Start request repeated':'START_LIMIT','CalledProcessError':'COMMAND_FAILURE',
              'No such file':'MISSING_FILE','Invalid argument':'INVALID_ARGUMENT'}
    print('HQ_REASON',','.join(v for k,v in causes.items() if k in log) or 'UNKNOWN',flush=True)


def start_previous():
    if hq_ready():
        return
    preflight()
    system('reset-failed','lastvn-hq')
    system('start','lastvn-hq')
    for _ in range(60):
        if hq_ready():
            time.sleep(1)
            if hq_ready():
                return
        time.sleep(.5)
    raise RuntimeError('HQ_NOT_READY')


XRAY = Path('/usr/local/etc/xray/config.json')
LIMITS = Path('/etc/lastos-limits.json')


GATEWAY = Path('/etc/lastos-limits-egress.json')


def meter_snapshot():
    """Only trust loopback listeners actually held by the running LastOS meter."""
    pid = sp.check_output(['systemctl','show','-p','MainPID','--value','lastos-limits'],
                          text=True, timeout=10).strip()
    if not pid.isdecimal() or int(pid) <= 1:
        raise RuntimeError('METER_NOT_RUNNING')
    proc = Path('/proc')/pid
    sockets = set()
    for fd in (proc/'fd').iterdir():
        try:
            sockets.add(os.readlink(fd))
        except FileNotFoundError:
            continue
    ports = set()
    for line in (proc/'net/tcp').read_text().splitlines()[1:]:
        fields = line.split()
        host, port = fields[1].split(':')
        if host == '0100007F' and fields[3] == '0A' and 'socket:['+fields[9]+']' in sockets:
            ports.add(int(port,16))
    runtime = proc/'root/run/credentials/lastos-limits.service/egress.json'
    gateway = GATEWAY.read_bytes()
    if runtime.exists() and json.loads(runtime.read_bytes())['inbounds'] != json.loads(gateway)['inbounds']:
        raise RuntimeError('METER_GATEWAY_DRIFT')
    return pid, gateway, ports


def meter_outbound(dest, port, snapshot, legacy):
    _, gateway, ports = snapshot
    if port not in ports:
        raise RuntimeError('METER_PORT_NOT_OWNED')
    nodes = [n for n in json.loads(gateway)['inbounds']
             if n.get('tag') == 'lastos-limits-egress']
    if (len(nodes) != 1 or nodes[0].get('listen') != '127.0.0.1'
            or nodes[0].get('port') != 16099 or nodes[0].get('protocol') != 'vless'
            or nodes[0].get('streamSettings') or nodes[0]['settings'].get('decryption') != 'none'):
        raise RuntimeError('CUSTOM_METER_GATEWAY')
    clients = nodes[0]['settings']['clients']
    if len(clients) != 1 or clients[0].get('flow') or not clients[0].get('id'):
        raise RuntimeError('CUSTOM_METER_ACCESS')
    user = dict(id=clients[0]['id'], encryption='none')
    peer = dict(address='127.0.0.1', port=port)
    settings = dict(vnext=[dict(peer, users=[user])]) if legacy else dict(peer, **user)
    return dict(tag=dest, protocol='vless', settings=settings)


def missing_routes(cfg, limits, snapshot=None, legacy=False):
    """Append exact matches after all existing policies, including blackholes."""
    rules = cfg['routing']['rules']
    outs = {o['tag']: o for o in cfg['outbounds'] if o.get('tag')}
    if len(outs) != sum(bool(o.get('tag')) for o in cfg['outbounds']):
        raise RuntimeError('DUPLICATE_OUTBOUND')
    added = []
    for node in cfg['inbounds']:
        if node['protocol'] != 'vless':
            continue
        tag = node['tag']
        port = str(node['port'])
        net = node.get('streamSettings', {}).get('network', 'tcp')
        managed = ((port in ('443','29443') and net in ('xhttp','splithttp')) or
                   (tag == 'lastvn-hysteria' and net == 'hysteria') or
                   (port == '2443' and tag == 'lastvn-tcp' and net in ('tcp','raw')) or
                   (node.get('listen') == '127.0.0.1' and
                    (port,net) in (('16201','ws'),('16202','grpc'))))
        for client in node['settings']['clients']:
            name = client['email']
            if name not in limits or limits[name].get('blocked'):
                continue
            dest = 'lastos-limit-' + name
            first = next((r for r in rules if tag in r.get('inboundTag',[tag])
                          and name in r.get('user',[name])
                          and outs.get(r.get('outboundTag'),{}).get('protocol') != 'blackhole'), None)
            if first is not None and first.get('outboundTag') != dest:
                continue
            if not managed:
                if first is None:
                    print('HQ_UNMANAGED_INBOUND')
                continue
            target = limits[name]['port']
            if type(target) is not int or not 16100 <= target < 17100:
                raise RuntimeError('METER_PORT_RANGE')
            if sum(item.get('port') == target for item in limits.values()) != 1:
                raise RuntimeError('METER_SHARED_PORT')
            if snapshot is not None and target not in snapshot[2]:
                raise RuntimeError('METER_PORT_NOT_OWNED')
            if dest not in outs:
                if snapshot is None:
                    raise RuntimeError('METER_OUTBOUND_ABSENT')
                if any(r.get('outboundTag') == dest and r.get('user') != [name] for r in rules):
                    raise RuntimeError('METER_FOREIGN_RULE')
                out = meter_outbound(dest, target, snapshot, legacy)
                cfg['outbounds'].append(out)
                outs[dest] = out
                print('METER_OUTBOUND_PREPARED')
            out = outs[dest]
            settings = out.get('settings',{})
            peers = settings.get('vnext',[settings])
            if (out.get('protocol') != 'vless' or len(peers) != 1
                    or peers[0].get('address') != '127.0.0.1'
                    or out.get('proxySettings') or out.get('streamSettings',{}).get('sockopt',{}).get('dialerProxy')):
                raise RuntimeError('METER_CUSTOM_TARGET')
            if peers[0].get('port') != target:
                if snapshot is None:
                    raise RuntimeError('METER_PORT_DRIFT')
                if out is cfg['outbounds'][0] or any(
                        r.get('outboundTag') == dest and r.get('user') != [name] for r in rules):
                    raise RuntimeError('METER_NONEXCLUSIVE_TARGET')
                expected = meter_outbound(dest, target, snapshot, 'vnext' in settings)
                previous = peers[0].get('port')
                if type(previous) is not int or not 16100 <= previous < 17100:
                    raise RuntimeError('METER_CUSTOM_PORT')
                peers[0]['port'] = target
                if out != expected:
                    peers[0]['port'] = previous
                    raise RuntimeError('METER_CUSTOM_OUTBOUND')
                print('METER_PORT_CORRECTION_PREPARED')
            if first is not None:
                continue
            rules.append(dict(type='field', user=[name], inboundTag=[tag], outboundTag=dest))
            added.append(port)
    return added


def check_candidate(path):
    # Evaluate the installed plan with only its config path redirected.
    code = """import runpy,sys
from pathlib import Path
plan = runpy.run_path(sys.argv[1])['plan']
assert 'XRAY' in plan.__globals__
plan.__globals__['XRAY'] = Path(sys.argv[2])
plan()
"""
    for cmd, reason in [
            (['/usr/bin/python3','-IB','-c',code,str(HQ/'hq.py'),str(path)], 'HQ_PLAN_REJECTED'),
            (['/usr/local/bin/xray','run','-test','-c',str(path)], 'XRAY_CONFIG_REJECTED')]:
        result = sp.run(cmd, capture_output=True, text=True, timeout=30,
                        env=dict(os.environ, XRAY_LOCATION_ASSET='/usr/local/share/xray'))
        if result.returncode:
            report(result.stdout+'\n'+result.stderr)
            raise RuntimeError(reason)


def routes():
    if not BACK.exists():
        return recover()
    meta = json.loads((BACK/'files.json').read_text())
    if (str(METRICS) not in meta or set(meta) - {str(p) for p in (METRICS,UNIT,PROFILE)}
            or any(p.exists() or p.is_symlink() for p in (UNIT,PROFILE))
            or digest(METRICS.read_bytes()) != meta[str(METRICS)][0]
            or digest((BACK/METRICS.name).read_bytes()) != meta[str(METRICS)][0]):
        raise RuntimeError('UNEXPECTED_ROLLBACK_STATE')
    if XRAY.is_symlink() or not XRAY.is_file():
        raise RuntimeError('UNEXPECTED_CONFIG_PATH')
    system('is-active','--quiet','lastos-limits')
    system('is-active','--quiet','xray')
    old, limits = XRAY.read_bytes(), LIMITS.read_bytes()
    cfg = json.loads(old)
    snapshot = meter_snapshot()
    legacy = "['settings']['vnext']" in (HQ/'hq.py').read_text()
    added = missing_routes(cfg, json.loads(limits), snapshot, legacy)
    if cfg != json.loads(old):
        data = (json.dumps(cfg,ensure_ascii=False,indent=2)+'\n').encode()
        with tempfile.TemporaryDirectory(dir=BACK) as tmp:
            candidate = Path(tmp)/'candidate.json'
            candidate.write_bytes(data)
            check_candidate(candidate)
        folder = Path(tempfile.mkdtemp(prefix='lastvn-routes-',dir=BACK.parent))
        (folder/'config.json').write_bytes(old)
        print('ROUTE_BACKUP',folder,flush=True)
        if XRAY.read_bytes() != old or LIMITS.read_bytes() != limits or meter_snapshot() != snapshot:
            raise RuntimeError('CONCURRENT_UPDATE')
        put(XRAY,data)
        restarting = False
        try:
            preflight()
            restarting = True
            system('restart','xray')
            time.sleep(2)
            system('is-active','--quiet','xray')
        except BaseException:
            if XRAY.read_bytes() != data:
                raise RuntimeError('CONCURRENT_UPDATE')
            put(XRAY,old)
            if restarting:
                system('reset-failed','xray')
                system('restart','xray')
            raise
        print('ROUTES_ADDED',len(added),'PORTS',*sorted(set(added)))
    else:
        preflight()
    recover()


def differences(left, right):
    fields = ('inbounds','outbounds','routing')
    changed = [key for key in fields if left.get(key) != right.get(key)]
    if {k:v for k,v in left.items() if k not in fields} != {k:v for k,v in right.items() if k not in fields}:
        changed.append('other')
    return ','.join(changed) or 'same'


def audit_routes():
    """Local status only. No writes, remote probes, or client identifiers."""
    import contextlib
    import io
    from collections import Counter
    for unit in ('xray','lastvn-front','nginx','lastvn-ws','lastos-limits','lastvn-hq','lastvn-perf'):
        result = sp.run(['systemctl','is-active',unit],capture_output=True,text=True,timeout=8)
        state = result.stdout.strip()
        label = 'xray (LastVN Direct)' if unit == 'xray' else unit
        print(label, state if state in ('active','inactive','activating','deactivating','failed','reloading') else 'unknown')
    print('HQ_READY_FILE',int(READY.is_file()))
    current = XRAY.read_bytes()
    cfg = json.loads(current)
    limits = json.loads(LIMITS.read_bytes())
    runtime = Path('/run/lastvn-front-config/config.json')
    if runtime.is_file():
        live = json.loads(runtime.read_bytes())
        adapted=json.loads(current)
        mains=[n for n in adapted['inbounds'] if str(n.get('port'))=='443']
        if len(mains)==1:
            mains[0].update(listen='127.0.0.1',port=29443)
        print('FRONT_COPY_DIFF',differences(adapted,live))
    listeners=set()
    for path in (Path('/proc/net/tcp'),Path('/proc/net/tcp6')):
        if path.exists():
            for row in path.read_text().splitlines()[1:]:
                cols=row.split()
                if cols[3]=='0A':
                    listeners.add(int(cols[1].split(':')[1],16))
    print('TCP_LISTEN',*(p for p in (443,2443,16099,16201,16202,19443,19449,19450,29443) if p in listeners))
    snapshot=None
    try:
        snapshot=meter_snapshot()
        ports={v['port'] for v in limits.values() if not v.get('blocked')}
        print('METER_PORTS',len(ports & snapshot[2]),'OF',len(ports))
    except (RuntimeError,sp.SubprocessError,OSError,ValueError,KeyError) as error:
        print('METER_STATE',str(error) if type(error) is RuntimeError else type(error).__name__)
    legacy = "['settings']['vnext']" in (HQ/'hq.py').read_text()
    results=Counter()
    for folder in BACK.parent.glob('lastvn-routes-*'):
        path=folder/'config.json'
        if (folder.is_symlink() or path.is_symlink() or not path.is_file()
                or folder.stat().st_uid != os.geteuid() or folder.stat().st_mode & 0o077):
            results['SKIPPED_UNSAFE_OR_MISSING']+=1
            continue
        try:
            before=json.loads(path.read_bytes())
            diff=differences(before,cfg)
            if diff=='same':
                results['ALREADY_ORIGINAL']+=1
                continue
            with contextlib.redirect_stdout(io.StringIO()):
                missing_routes(before,limits,snapshot,legacy)
            if before==cfg:
                expected=(json.dumps(before,ensure_ascii=False,indent=2)+'\n').encode()
                results['EXACT' if expected==current else 'FORMAT_ONLY']+=1
            else:
                results['BEFORE_DIFF='+diff+' REPLAY_DIFF='+differences(before,cfg)]+=1
        except RuntimeError as err:
            results['REPLAY_'+str(err)]+=1
        except (OSError,ValueError,TypeError,KeyError,IndexError,AttributeError):
            results['UNREADABLE']+=1
    print('ROUTE_BACKUPS',sum(results.values()))
    for reason,count in results.items():
        print(reason,count)
    if not results:
        print('NO_ROUTE_BACKUP_FOUND')
    print('READ_ONLY_DONE')


def original_routes(root, current, limits, snapshot, legacy):
    """Only undo a byte-exact replay of 649141b, never guess from timestamps."""
    candidates = set()
    for folder in root.glob('lastvn-routes-*'):
        path = folder/'config.json'
        if folder.is_symlink() or path.is_symlink() or not path.is_file():
            continue
        if folder.stat().st_uid != os.geteuid() or folder.stat().st_mode & 0o077:
            continue
        before = path.read_bytes()
        try:
            candidate = json.loads(before)
            missing_routes(candidate, limits, snapshot, legacy)
            expected = (json.dumps(candidate,ensure_ascii=False,indent=2)+'\n').encode()
            if expected == current and candidate != json.loads(before):
                candidates.add(before)
        except (RuntimeError, ValueError, KeyError, TypeError, IndexError):
            continue
    if len(candidates) != 1:
        raise RuntimeError('NO_UNIQUE_649141B_MATCH')
    return candidates.pop()


def undo_routes():
    if BACK.exists() or UNIT.exists() or XRAY.is_symlink():
        raise RuntimeError('UNEXPECTED_INSTALL_STATE')
    current = XRAY.read_bytes()
    limits = LIMITS.read_bytes()
    snapshot = meter_snapshot()
    legacy = "['settings']['vnext']" in (HQ/'hq.py').read_text()
    original = original_routes(BACK.parent,current,json.loads(limits),snapshot,legacy)
    folder = Path(tempfile.mkdtemp(prefix='lastvn-before-undo-',dir=BACK.parent))
    (folder/'config.json').write_bytes(current)
    print('CURRENT_CONFIG_SAVED',folder,flush=True)
    draft = folder/'original.json'
    draft.write_bytes(original)
    check = sp.run(['/usr/local/bin/xray','run','-test','-c',str(draft)],
                   env=dict(os.environ,XRAY_LOCATION_ASSET='/usr/local/share/xray'),
                   capture_output=True,timeout=30)
    if check.returncode:
        raise RuntimeError('ORIGINAL_CONFIG_REJECTED')
    if XRAY.read_bytes()!=current or LIMITS.read_bytes()!=limits or meter_snapshot()!=snapshot:
        raise RuntimeError('CONCURRENT_UPDATE')
    active = sp.run(['systemctl','is-active','--quiet','lastvn-hq'],timeout=10).returncode == 0
    system('stop','lastvn-hq')
    try:
        if XRAY.read_bytes()!=current or LIMITS.read_bytes()!=limits:
            raise RuntimeError('CONCURRENT_UPDATE')
        put(XRAY,original)
        system('reset-failed','xray')
        system('restart','xray')
        time.sleep(3)
        system('is-active','--quiet','xray')
    except BaseException:
        if XRAY.read_bytes()==original:
            put(XRAY,current)
            system('reset-failed','xray')
            system('restart','xray')
        if active and XRAY.read_bytes()==current:
            start_previous()
        raise
    print('DE_ROUTES_RESTORED HQ_STOPPED XRAY_ACTIVE')


def recover():
    # Previous release may have put every file back and then failed in restart().
    # Retrying rollback in that case used to skip the failed service entirely.
    if not BACK.exists():
        if hq_ready():
            print('HQ_ALREADY_READY')
            return
        raise RuntimeError('NO_PERF_BACKUP')
    rollback(recovering=True)


def rollback(recovering=False):
    meta=json.loads((BACK/'files.json').read_text())
    if recovering and (str(METER) in meta or str(METRICS) not in meta):
        raise RuntimeError('NOT_THE_EXPECTED_METER_UNCHANGED_BACKUP')
    changed=[]
    for name,pair in meta.items():
        path=Path(name)
        if path not in (UNIT,METER,METRICS,PROFILE) or path.is_symlink():
            raise ValueError('Unsafe target')
        now=digest(path.read_bytes()) if path.exists() else None
        if now not in pair:
            raise ValueError('Later change: '+name)
        if pair[0] and digest((BACK/path.name).read_bytes())!=pair[0]:
            raise ValueError('Invalid backup')
        if now==pair[1]:
            changed.append(path)
    if UNIT in changed:
        system('disable','--now',UNIT.name)
    for path in changed:
        if meta[str(path)][0] is None:
            path.unlink()
        else:
            put(path,(BACK/path.name).read_bytes())
    if UNIT in changed:
        system('daemon-reload')
    if METRICS in changed:
        system('reset-failed','lastvn-hq')
    restart(changed)
    if str(METRICS) in meta and METRICS not in changed:
        start_previous()
    if recovering and not hq_ready():
        raise RuntimeError('HQ_NOT_READY')
    BACK.rename(BACK.with_name(BACK.name+'.restored.'+str(time.time_ns())))
    print('HQ_RECOVERED' if recovering else 'PERF_ROLLBACK_OK')


def install():
    if BACK.exists() or any(p.exists() or p.is_symlink() for p in (UNIT,PROFILE)):
        raise ValueError('Existing installation or backup')
    system('is-active','--quiet','lastos-limits')
    system('is-active','--quiet','lastvn-hq')
    preflight()
    if not hq_ready():
        raise RuntimeError('HQ_NOT_READY_BEFORE_UPDATE')
    for p in (METER,METRICS):
        if p.is_symlink() or p.stat().st_uid != os.geteuid() or p.stat().st_mode & 0o022:
            raise ValueError('Unexpected file ownership')
    old = {p:p.read_bytes() for p in (METER,METRICS)}
    if digest(old[METRICS]) not in (digest((HERE/'metrics.py').read_bytes()),
        'aa7d9362932b8c889ba526788dc9796aae91548142cfe087ee668a9f90c60721',
        '00109728270a902cb0e28eb041088f7858b4e6d9b16ed2ebac601046c6bf5e52'):
        raise ValueError('Custom HQ metrics. No changes.')
    metrics=(HERE/'metrics.py').read_bytes()
    if not (HQ/'governor.py').is_file():
        metrics=metrics.replace(b'from governor import connections',b'def connections(): return None')
    files={PROFILE:(HERE/'net_profile.py').read_bytes(),UNIT:NETWORK}
    if metrics!=old[METRICS]:
        files[METRICS]=metrics
    new=meter(old[METER].decode()).encode()
    if new!=old[METER]:
        files[METER]=new
    else:
        print('METER_UNCHANGED')
    for path,data in files.items():
        if path!=UNIT:
            compile(data,str(path),'exec')
    with tempfile.TemporaryDirectory(dir=BACK.parent) as tmp:
        folder=Path(tmp)/'backup'
        folder.mkdir(mode=0o700)
        meta={}
        for path,data in files.items():
            if path in old:
                (folder/path.name).write_bytes(old[path])
            meta[str(path)]=[digest(old[path]) if path in old else None,digest(data)]
        (folder/'files.json').write_text(json.dumps(meta))
        (folder/'performance.py').write_bytes(Path(__file__).read_bytes())
        folder.rename(BACK)
    try:
        for path,data in files.items():
            if (path.read_bytes() if path.exists() else None)!=old.get(path):
                raise ValueError('Concurrent update')
            put(path,data)
        system('daemon-reload')
        system('enable','--now',UNIT.name)
        restart(files)
    except BaseException:
        rollback()
        raise
    print('PERF_DE_APPLIED')


if __name__=='__main__':
    if os.geteuid() or not Path('/etc/lastvn-central-de').is_file() or sys.argv[1:] not in (['apply'],['rollback'],['recover'],['undo-routes'],['audit']):
        raise SystemExit('DE root: apply|rollback|recover|undo-routes|audit')
    if sys.argv[1:] == ['audit']:
        try:
            audit_routes()
        except Exception as error:
            sys.exit('AUDIT_STOPPED '+type(error).__name__)
        sys.exit(0)
    os.umask(0o077)
    with open('/run/lock/lastos-admin.lock','a') as lock, open('/run/lastvn-hq-install.lock','a') as other:
        for f in (lock,other):
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        try:
            {'apply':install,'rollback':rollback,'recover':recover,'undo-routes':undo_routes}[sys.argv[1]]()
        except (RuntimeError,sp.SubprocessError) as error:
            log=sp.run(['journalctl','-u','lastvn-hq.service','-n','80','--no-pager','-o','cat'],
                       capture_output=True,text=True,timeout=10)
            report(log.stdout)
            sys.exit('PERF_STOPPED '+str(error))
