"""Prepare, but do not activate, verified LastVN mailbox settings on DE."""
import getpass
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parent))
import mail_ready

ADDRESS = 'support@lastvn.ru'


def settings(previous, host, password):
    cfg = dict(previous)
    cfg.setdefault('support', previous['mail'])
    cfg.setdefault('notify_to', previous['mail'])
    cfg.pop('postbox', None)
    cfg.update(mail=ADDRESS, password=password, smtp_host=host)
    return cfg


def main():
    if os.geteuid() or not sys.stdin.isatty():
        sys.exit('Use a root console on DE')
    os.umask(0o077)
    host = input('SMTP hostname for support@lastvn.ru: ').strip().lower()
    if not re.fullmatch(r'[a-z0-9][a-z0-9.-]*[.][a-z]{2,63}', host):
        sys.exit('Invalid host')
    folder = Path('/etc/lastvn-mail')
    old = json.loads((folder/'smtp.json').read_bytes())
    portal = Path('/run/credentials/lastvn-portal.service/smtp.json')
    if not portal.exists():
        sys.exit('Cannot verify current portal recipient')
    current = json.loads(portal.read_bytes())
    print('SMTP login', ADDRESS, 'on', host)
    password = getpass.getpass('Mailbox app password: ')
    cfg = settings(current, host, password)
    result = mail_ready.check(cfg)
    if not result.startswith('SMTP_TLS_AUTH_OK'):
        sys.exit(result)
    target = Path('/root/lastvn-support-prepared')
    target.mkdir(mode=0o700)
    (target/'portal.json').write_text(json.dumps(cfg))
    if result.endswith(' 465'):
        (target/'notifications.json').write_text(json.dumps(settings(old, host, password)))
    print(result, 'PREPARED_ONLY', target)


if __name__ == '__main__':
    main()
