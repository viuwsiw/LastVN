"""Local DE data snapshots. Never send these full database copies to RU."""
from contextlib import closing
from pathlib import Path
import os
import re
import tempfile
import time

from rollout import backup, restore


class Deferred(Exception):
    """Retry later, keeping the previous verified snapshot."""


def check_pressure(metrics, now):
    try:
        text = metrics.read_text()
    except OSError as exc:
        raise Deferred("Missing telemetry") from exc
    stamp = re.findall(r'^lastvn_sample_timestamp_seconds (\d{1,12})$',text,re.M)
    level = re.findall(r'^lastvn_governor_level ([0-4])$',text,re.M)
    if len(stamp)!=1 or not 0<=now-int(stamp[0])<=20 or level not in (['0'],['1'],['2']):
        raise Deferred("High pressure or stale telemetry")


def snapshot(db, key, destination, metrics=Path('/run/lastvn-hq/lastvn.prom')):
    """Caller owns a private destination directory and a dedicated DB connection."""
    if len(key)!=32 or destination.is_symlink() or destination.parent.stat().st_mode & 0o077:
        raise ValueError('Require a 256-bit key and private backup directory')
    start = time.monotonic()
    last = None

    def guard(force=False):
        nonlocal last
        now = time.monotonic()
        if now-start>120:
            raise Deferred("Snapshot deadline")
        if force or last is None or now-last>=1:
            check_pressure(metrics,time.time())
            last = now

    guard()
    blob = backup(db,key,guard=guard)
    guard(True)
    with tempfile.NamedTemporaryFile(dir=destination.parent,delete=False) as out:
        tmp = Path(out.name)
    try:
        with tmp.open('wb') as stream:
            for index in range(0,len(blob),262144):
                guard()
                stream.write(blob[index:index+262144])
            stream.flush()
            os.fsync(stream.fileno())
        del blob
        guard(True)
        with closing(restore(tmp.read_bytes(),key)) as restored:
            for table in ('users','subscriptions','devices'):
                restored.execute(f'SELECT 1 FROM {table} LIMIT 0')
        guard(True)
        os.replace(tmp,destination)
        fd = os.open(destination.parent,os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        tmp.unlink(missing_ok=True)
