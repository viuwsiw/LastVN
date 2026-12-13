import getpass
import os
import re
import sys
import tempfile
from pathlib import Path
from telegram_bot import call

folder = Path('/etc/lastvn-telegram')


def save(name,value,mode):
    with tempfile.NamedTemporaryFile(dir=folder,delete=False,mode='w') as f:
        f.write(value+'\n')
    os.chmod(f.name,mode)
    os.replace(f.name,folder/name)


if sys.argv[1]=='token':
    key = getpass.getpass('BotFather token (hidden): ').strip()
    if not re.fullmatch(r'[0-9]+:[A-Za-z0-9_-]{30,}',key):
        sys.exit('Invalid token format')
    try:
        info = call(key,'getMe')
        webhook = call(key,'getWebhookInfo')
    except Exception:
        sys.exit('Check token and Telegram API access from DE')
    if webhook['url']:
        sys.exit('Bot already has a webhook. Setup stopped.')
    print('Bot @'+info['username'])
    save('bot.token',key,0o600)
else:
    if (folder/'admin').exists():
        print('Existing Telegram ID preserved')
        sys.exit()
    uid = input('Send /id to the bot from @iuanvl. Enter your numeric Telegram ID: ').strip()
    if not re.fullmatch('[1-9][0-9]{0,15}',uid):
        sys.exit('Invalid numeric ID. Run setup_bot.py admin again.')
    try:
        account = call((folder/'bot.token').read_text().strip(),'getChat',chat_id=int(uid))
    except Exception:
        sys.exit('Send /id first. Retry setup_bot.py admin.')
    if account['type']!='private' or account.get('username','').lower()!='iuanvl' or account['id']!=int(uid):
        sys.exit('Expected @iuanvl. No admin enabled.')
    save('admin',uid,0o644)
    print('ADMIN_ID_OK. Sign in as mama_test and link Telegram.')
