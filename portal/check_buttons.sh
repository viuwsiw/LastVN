#!/bin/bash
set -euo pipefail
cd /opt/lastvn-portal
systemctl is-active lastvn-portal lastvn-data lastvn-manager.socket lastvn-manager.service
python3 -B - <<'PY'
from telegram_bot import call,Path
key=Path('/etc/lastvn-telegram/bot.token').read_text().strip()
try:
    info=call(key,'getWebhookInfo')
except Exception as exc:
    raise SystemExit('BOT_API_ERROR '+type(exc).__name__)
if info['url']:
    raise SystemExit('BOT_WEBHOOK_CONFLICT')
print('BOT_API_OK')
PY
runuser -u lastvn-portal -- python3 -B - <<'PY'
import portal as a
import manager as m
from contextlib import closing
uid=a.tg.owner()
if not uid:
    raise SystemExit('BOT_ADMIN_ID_MISSING')
try:
    with closing(a.connect()) as db:
        if a.tg.linked(db,a.tg.ADMIN)!=uid:
            raise SystemExit('BOT_LINK_REQUIRED: mama_test')
        if not a.tg.authorized(a,db,uid):
            raise SystemExit('BOT_SUBSCRIPTION_BINDING_REQUIRED: mama_test')
    if not m.request(uid,'cancel','diagnostic').get('text'):
        raise SystemExit('BOT_SOCKET_ERROR')
except Exception as exc:
    raise SystemExit('BOT_CHECK_FAILED '+type(exc).__name__)
print('BOT_ADMIN_AND_SOCKET_OK')
PY
invocation=$(systemctl show -p InvocationID --value lastvn-portal)
journalctl "_SYSTEMD_INVOCATION_ID=$invocation" -o cat --no-pager -n 50 | grep -E '^(LASTVN_BOT_READY|Telegram (API|polling|dispatch|callback|edit|update))' | tail -8 || true
