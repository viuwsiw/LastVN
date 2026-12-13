"""Configure the portal only. Do not copy Cloud keys into LastOS SMTP settings."""
import getpass
import json
import os
from pathlib import Path
import subprocess
import sys

root=Path('/etc/systemd/system/lastvn-portal.service.d')
drop=root/'90-postbox.conf'
path=Path('/etc/lastvn-mail/portal-postbox.json')
if os.geteuid() or not Path('/opt/lastvn-portal/delivery.py').exists():
    sys.exit('DE_PORTAL_UPDATE_REQUIRED')
if sys.argv[1:]==['smtp']:
    drop.unlink(missing_ok=True)
    path.unlink(missing_ok=True)
else:
    sender=input('Verified Postbox email: ').strip()
    key=getpass.getpass('Static key ID: ').strip()
    secret=getpass.getpass('Static key secret: ').strip()
    if not key or not secret or '@' not in sender:
        sys.exit('Missing configuration')
    os.umask(0o077)
    temp=path.with_suffix('.tmp')
    temp.write_text(json.dumps(dict(mail=sender,postbox=dict(sender=sender,key_id=key,secret=secret))))
    temp.replace(path)
    root.mkdir(exist_ok=True)
    drop.write_text('[Service]\nLoadCredential=\nLoadCredential=smtp.json:'+str(path)+'\n')
subprocess.run(['systemctl','daemon-reload'],check=True)
subprocess.run(['systemctl','restart','lastvn-portal'],check=True)
