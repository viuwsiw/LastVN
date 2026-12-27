"""Plan an atomic extension of the installed DE feeds. No writes or restarts."""
import base64
import hashlib
import inspect
import json
from pathlib import Path
import subprocess

import stable_refresh as stable
from stable_refresh import need

TOKENS = Path('/usr/local/etc/xray/lastvn.tokens')
TITLE = 'LastVN | 🇷🇺 WebSocket OVER50GB'
ANCHOR = b'        if not manually and not split:\n            try:\n                links = decoded_profiles(profile.strip())\n'
GATE = b'        if (CENTRAL_DE and not split and not location.query and\n                self.headers.get("User-Agent","").lower().startswith("incy/")):\n'


def _over50_link(lines, owner):
    """Build the same WS URI for raw, manual and Stable feeds."""
    from urllib.parse import parse_qs, quote, unquote, urlencode, urlsplit
    from uuid import UUID
    title = 'LastVN | 🇷🇺 WebSocket OVER50GB'
    host = '193-233-250-22.sslip.io'
    path = '/lastvn-over50gb'
    names = ('LastVN | 🇩🇪 WebSocket 2 ⚡⚡', 'LastVN | 🇩🇪 WebSocket 2 ⚡⚡ (AdBlock YT)')
    ids = set()
    for line in lines:
        if not line or line.startswith('#'):
            continue
        url = urlsplit(line)
        name = unquote(url.fragment)
        args = parse_qs(url.query, keep_blank_values=True)
        if name == title or path in args.get('path', ()):
            raise ValueError('OVER50_DUPLICATE')
        if name not in names:
            continue
        if (url.scheme != 'vless' or not url.username or url.password is not None
                or url.port not in (443, 19443) or args.get('type') != ['ws']
                or args.get('security') != ['tls'] or args.get('encryption', ['none']) != ['none']):
            raise ValueError('OVER50_INVALID_SOURCE')
        ids.add(str(UUID(url.username)))
    if not owner or ids != {str(UUID(owner))}:
        raise ValueError('OVER50_OWNER_MISMATCH')
    uid, = ids
    query = urlencode(dict(encryption='none', security='tls', type='ws', sni=host,
                           host=host, path=path, alpn='http/1.1'), quote_via=quote)
    return f'vless://{uid}@{host}:19450?{query}#{quote(title, safe="")}'


def _over50_feed(profile, nick, token):
    import base64
    import json
    from pathlib import Path
    try:
        account = json.loads(Path('/run/lastvn-data/accounts.json').read_bytes())[nick]
        policy = json.loads(POLICY.read_bytes())[nick]
        if account.get('active') is not True or account.get('token') != token or policy.get('blocked'):
            return profile
        owner = direct_profile((PROFILES / token).read_bytes().strip()).username
        raw = base64.b64decode(profile.strip(), validate=True)
        link = _over50_link(raw.decode().splitlines(), owner)
        sep = b'' if raw.endswith(b'\n') else b'\n'
        return base64.b64encode(raw + sep + link.encode())
    except (OSError, ValueError, TypeError, KeyError, AttributeError, StopIteration, IndexError):
        return profile


def _patch(src):
    # Leave the ED helper adjacent to class Handler for ws_rollout.py rollback.
    mark = b'\nSTABLE_APPROVED = '
    helpers = ('\n\n' + inspect.getsource(_over50_link) + '\n\n' +
               inspect.getsource(_over50_feed)).encode()
    hook = (b'        if CENTRAL_DE and not split and (not location.query or manually):\n'
            b'            profile = _over50_feed(profile, nick, token)\n')
    need(src.count(mark) == src.count(ANCHOR) == src.count(GATE) == 1
         and src.index(mark) < src.index(ANCHOR) < src.index(GATE)
         and src.count(b'if digest in STABLE_APPROVED:') == 1
         and src.count(b'profile = candidate\n') + src.count(b'profile = ws_early_payload(candidate)\n') == 1,
         'OVER50_UNKNOWN_GENERATOR')
    if b'_over50_' in src:
        need(src.count(helpers + mark) == src.count(hook + ANCHOR) == 1
             and src.count(b'_over50_') == 4, 'OVER50_CUSTOM_GENERATOR')
        return src
    return src.replace(mark, helpers + mark).replace(ANCHOR, hook + ANCHOR)


def _manual(api, token):
    return base64.b64decode(api['pilot']['request'](token, '?format=profile').strip(), validate=True)


def _xray(doc):
    result = subprocess.run(['/usr/local/bin/xray', 'run', '-test', '-c', 'stdin:'],
                            input=json.dumps(doc).encode(), timeout=10, capture_output=True)
    need(result.returncode == 0, 'OVER50_XRAY_INVALID')


def plan(before, api):
    patched = _patch(before)
    installed = patched == before
    approved, checks = api['prepare']()
    need(checks and len(checks) == len(approved), 'OVER50_NO_ACCOUNTS')
    # Prepare validates owners, meters and Stable on the existing live feed.
    names = {t: n for n, t in (line.split() for line in TOKENS.read_text().splitlines() if line.strip())}
    expected, hashes = {}, set()
    for token, (response, payload) in checks.items():
        mime, body = response
        docs = json.loads(payload)
        need(docs and docs[-1].get('remarks') == '🇩🇪 LastVN | Stable', 'OVER50_MISSING_STABLE')
        tail = docs[-1]
        lines = [s for s in body.decode().splitlines() if s and not s.startswith('#')]
        manual = _manual(api, token)
        raw = manual.decode().splitlines()
        if installed:
            need(lines and raw and lines[-1] == raw[-1], 'OVER50_MANUAL_MISMATCH')
            lines, raw = lines[:-1], raw[:-1]
        owner = tail['outbounds'][0]['settings']['id']
        link = _over50_link(lines, owner)
        need(_over50_link(raw, owner) == link, 'OVER50_MANUAL_OWNER')
        new = api['stable_array'](lines + [link], tail)
        need(new[-2].get('remarks') == TITLE and new[-1] == tail, 'OVER50_PROFILE_FORMAT')
        if installed:
            need(docs == new and manual.decode().splitlines()[-1] == link,
                 'OVER50_PROFILE_CHANGED')
        else:
            need(new[:-2] == docs[:-1], 'OVER50_PREVIOUS_PROFILES_CHANGED')
            body += (b'' if body.endswith(b'\n') else b'\n') + link.encode() + b'\n'
            manual += (b'' if manual.endswith(b'\n') else b'\n') + link.encode()
        _xray(new[-2])
        candidate = json.dumps(new, sort_keys=True, separators=(',', ':')).encode()
        prefix = names[token].encode() + b'\0' + token.encode() + b'\0'
        need(hashlib.sha256(prefix + payload).hexdigest() in approved, 'OVER50_UNKNOWN_DIGEST')
        hashes.add(hashlib.sha256(prefix + candidate).hexdigest())
        expected[token] = ((mime, body), candidate, manual)
    need(len(hashes) == len(checks), 'OVER50_DUPLICATE_ACCOUNT')
    after = stable.update(patched, hashes)
    if after == before:
        verify(api, expected)
    return after, expected


def verify(api, expected):
    stable.verify(api, {t: item[:2] for t, item in expected.items()})
    for token, (_, _, manual) in expected.items():
        need(_manual(api, token) == manual, 'OVER50_MANUAL_CHANGED')
    approved, checks = api['prepare']()
    src = api['SUB'].read_bytes()
    need(checks.keys() == expected.keys() and stable.update(src, approved) == src
         and all(checks[t][1] == item[1] for t, item in expected.items()),
         'OVER50_REFRESH_MISMATCH')
