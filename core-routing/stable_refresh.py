"""Revalidate the installed DE INCY profiles without replacing the live generator."""
import ast
import json
import os
from pathlib import Path
import re
import runpy
import signal
import sys
import tempfile

ROOT = Path('/root/lastvn-stable-existing')
KEY = 'STABLE_APPROVED'


def need(ok, message):
    if not ok:
        raise RuntimeError(message)


def update(src, approved):
    text = src.decode()
    assignments = [n for n in ast.parse(text).body if isinstance(n, ast.Assign)
                   and any(isinstance(t, ast.Name) and t.id == KEY for t in n.targets)]
    need(len(assignments) == 1 and 'if digest in STABLE_APPROVED:' in text,
         'EXPECTED_INSTALLED_STABLE')
    node = assignments[0]
    old = ast.literal_eval(node.value)
    need(isinstance(old, list) and node.lineno == node.end_lineno and approved and
         all(re.fullmatch('[a-f0-9]{64}', x) for x in old + list(approved)), 'INVALID_APPROVALS')
    lines = text.splitlines(keepends=True)
    line = lines[node.lineno-1]
    need(line.strip() == KEY+' = '+repr(old), 'UNKNOWN_APPROVAL_FORMAT')
    lines[node.lineno-1] = line.replace(repr(old), repr(sorted(approved)))
    out = ''.join(lines)
    compile(out, 'subscription', 'exec')
    return out.encode()


def verify(api, checks):
    enabled = b'profile = ws_early_payload(candidate)' in api['SUB'].read_bytes()
    if enabled:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from ws_early import ws_early_payload
    fetch, ordinary = api['fetch'], api['ordinary']
    for token, (original, payload) in checks.items():
        if enabled:
            payload = ws_early_payload(payload)
        need(ordinary(fetch(token)) == ordinary(original), 'LEGACY_CHANGED')
        need(fetch(token, True) == ('application/json', payload), 'INCY_MISMATCH')


def refresh(api, action, root):
    sub = api['SUB']
    before = sub.read_bytes()
    update(before, {'0'*64})
    approved, checks = api['prepare']()
    need(checks and len(approved) == len(checks), 'NO_VERIFIED_ACCOUNTS')
    for _, payload in checks.values():
        docs = json.loads(payload)
        need(docs[-1].get('remarks') == '🇩🇪 LastVN | Stable', 'MISSING_STABLE')
    after = update(before, approved)
    print('VERIFIED_ACCOUNTS', len(checks), flush=True)
    if before == after:
        verify(api, checks)
    elif action == 'check':
        print('STABLE_REFRESH_REQUIRED')
        return
    else:
        folder = Path(tempfile.mkdtemp(prefix='refresh-', dir=root))
        (folder/'before').write_bytes(before)
        (folder/'after').write_bytes(after)
        print('BACKUP', folder, flush=True)
        need(sub.read_bytes() == before, 'HANDLER_CHANGED')
        try:
            api['save'](after)
            api['restart']()
            verify(api, checks)
            need(sub.read_bytes() == after, 'HANDLER_CHANGED')
        except BaseException:
            if sub.read_bytes() == after:
                api['save'](before)
                api['restart']()
                print('PREVIOUS_HANDLER_RESTORED')
            raise
    print('STABLE_EXISTING_LOCAL_OK', len(checks))


def main():
    import fcntl
    need(os.getuid() == 0 and Path('/etc/lastvn-central-de').is_file(), 'DE_ROOT_ONLY')
    need(sys.argv[1:] in (['check'], ['apply']), 'USE_CHECK_OR_APPLY')
    os.umask(0o077)
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for name in ('stable_existing.py','stable_prod.py','dns_prod.py'):
            p = ROOT/name
            need(p.is_file() and not p.is_symlink() and p.stat().st_uid == 0
                 and not p.stat().st_mode & 0o022, 'CHECK_STABLE_INSTALLATION')
        api = runpy.run_path(str(ROOT/'stable_existing.py'))
        sub = api['SUB']
        need(not sub.is_symlink() and sub.stat().st_uid == 0, 'UNSAFE_HANDLER')
        refresh(api, sys.argv[1], ROOT)


if __name__ == '__main__':
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        main()
    except Exception as exc:
        code = str(exc)
        sys.exit(code if re.fullmatch('[A-Z0-9_]{3,64}', code) else 'STABLE_FAILED '+type(exc).__name__)
