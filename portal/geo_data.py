"""Install a verified DB-IP City Lite snapshot, never transmit visitor IPs."""
from pathlib import Path
import tempfile
import gzip
import shutil
import hashlib
import os
import subprocess
import maxminddb

URL='https://download.db-ip.com/free/dbip-city-lite-2026-12.mmdb.gz'
SHA='9d04994aff5295a26485012de9ef78510b62d2855f23b770f6934235afc12ae4'


def prepare(where,archive=None):
    if not archive:
        archive=where/'city.gz'
        subprocess.run(['curl','-q','-fsSL','--proto','=https','--proto-redir','=https',
                        '--max-time','180','--retry','2',URL,'-o',str(archive)],check=True)
    if hashlib.sha256(archive.read_bytes()).hexdigest()!=SHA:
        raise ValueError('DB-IP archive checksum mismatch')
    dest=where/'city.mmdb'
    with gzip.open(archive,'rb') as src,dest.open('wb') as out:
        shutil.copyfileobj(src,out)
    with maxminddb.open_database(str(dest),mode=maxminddb.MODE_MMAP) as db:
        if not db.get('92.243.74.67').get('country',{}).get('iso_code'):
            raise ValueError('Missing country data')
    return dest


def install(target):
    with tempfile.TemporaryDirectory(dir=target) as tmp:
        dest=prepare(Path(tmp))
        dest.chmod(0o644)
        os.replace(dest,target/'city.mmdb')
    shutil.copytree(Path(__file__).parent/'maxminddb',target/'maxminddb',dirs_exist_ok=True)
    for p in (target/'maxminddb').iterdir():
        if p.is_file():
            p.chmod(0o644)
    (target/'maxminddb').chmod(0o755)
