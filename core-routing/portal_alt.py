"""Stage DE web routes. Only explicit web-activate restarts running services."""

import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import portal_route as route
import entry_check

BACK = Path("/root/lastvn-portal-alt")


def candidate(path, body):
    if path == route.GEN:
        key = b'("direct", "ru-v4", "block", "lastvn-portal-tls")'
        if body.count(key) != 2 or route.ALT_TAG.encode() in body:
            raise ValueError("Unknown generator")
        result = body.replace(key, key[:-1] + b', "lastvn-portal-19443")')
        compile(result, str(path), "exec")
        return result
    cfg = json.loads(body)
    rules = cfg["routing"]["rules"]
    outs = cfg["outbounds"]
    if [o for o in outs if o.get("tag") in (route.TAG, route.ALT_TAG)] != [route.OUT]:
        raise ValueError("Unknown portal outbound")
    marked = [
        r
        for r in rules
        if r.get("outboundTag") in (route.TAG, route.ALT_TAG)
        or "full:lastvn.ru" in r.get("domain", [])
    ]
    if marked != [route.RULE]:
        raise ValueError("Unknown portal policy")
    i = rules.index(route.RULE)
    if any(not r.get("outboundTag", "").startswith("lastos-limit-") for r in rules[:i]):
        raise ValueError("Unexpected rule order")
    rules.insert(i + 1, route.ALT_RULE)
    outs.append(route.ALT_OUT)
    return json.dumps(cfg, ensure_ascii=False, indent=2).encode()


def validate(path, body):
    if path == route.GEN:
        compile(body, str(path), "exec")
        return
    with tempfile.NamedTemporaryFile(suffix=".json") as f:
        f.write(body)
        f.flush()
        subprocess.run(
            [route.de.XRAY, "run", "-test", "-c", f.name],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=15,
        )


def verify(mode, base, origin):
    results = entry_check.check(mode, base, origin)
    if (
        results[0] != "page=OK"
        or not results[1].startswith("status=ru/de/auth/mail=")
        or results[1][-2] != "1"
        or results[2:] != ["me=OK", "auth_key=OK"]
    ):
        raise RuntimeError("Portal check failed")


def website(path, body):
    """Upgrade a known DE installation with either one or both TLS rules."""
    if path == route.GEN:
        key = (
            b'("direct", "ru-v4", "block", "lastvn-portal-tls", "lastvn-portal-19443")'
        )
        if body.count(key) == 2:
            return body
        return candidate(path, body)
    cfg = json.loads(body)
    if route.ALT_OUT not in cfg["outbounds"]:
        cfg = json.loads(candidate(path, body))
    rules = cfg["routing"]["rules"]
    outs = cfg["outbounds"]
    if [o for o in outs if o.get("tag") in (route.TAG, route.ALT_TAG)] != [
        route.OUT,
        route.ALT_OUT,
    ]:
        raise ValueError("Unexpected portal outbounds")
    if [o.get("protocol") for o in outs if o.get("tag") == "direct"] != ["freedom"]:
        raise ValueError("Unexpected DE egress")
    i = rules.index(route.RULE)
    if rules[i : i + 2] != [route.RULE, route.ALT_RULE] or any(
        not r.get("outboundTag", "").startswith("lastos-limit-") for r in rules[:i]
    ):
        raise ValueError("Unexpected portal order")
    if any(
        set(route.WEB_NAMES).intersection(r.get("domain", []))
        or r.get("outboundTag") in (route.TAG, route.ALT_TAG)
        for r in rules[:i] + rules[i + 2 :]
    ):
        raise ValueError("Custom portal rule")
    ru = next(
        j
        for j, r in enumerate(rules)
        if r.get("outboundTag") == "ru-v4" and "domain:ru" in r.get("domain", [])
    )
    # Preserve user accounting, private-address denies and existing TLS endpoints.
    if ru < i + 2 or any(r.get("outboundTag") == "ru-v4" for r in rules[:ru]):
        raise ValueError("Unexpected RU order")
    rules[i : i + 2] = route.WEB_RULES
    rules.insert(ru, route.WEB_DIRECT)
    return json.dumps(cfg, ensure_ascii=False, indent=2).encode()


def stage(mode, *, transform=candidate, backup=None):
    directory = backup or BACK
    undo = mode == "rollback"
    old, new = {}, {}
    if directory.is_symlink() or (
        directory.exists()
        and (directory.stat().st_uid or directory.stat().st_mode & 0o077)
    ):
        raise ValueError("Unsafe backup")
    for p in route.FILES:
        if (
            p.is_symlink()
            or not p.is_file()
            or p.stat().st_uid
            or p.stat().st_mode & 0o022
        ):
            raise ValueError("Unsafe input")
        old[p] = p.read_bytes()
    if directory.exists():
        before = {p: (directory / p.name).read_bytes() for p in old}
        after = {p: transform(p, before[p]) for p in old}
        if old != after:
            raise ValueError("Files changed since staging")
        if not undo:
            print("ALT_ALREADY_STAGED")
            return
        new = before
    elif undo:
        raise ValueError("Missing backup")
    else:
        new = {p: transform(p, old[p]) for p in old}
    for path, body in new.items():
        validate(path, body)
    if not undo:
        for alt in (False, True):
            route.probe(route.de.XRAY, check=verify, alternate=alt)
        if mode == "check":
            print("ALT_CHECK_OK")
            return
        with tempfile.TemporaryDirectory(dir=directory.parent) as tmp:
            for p in old:
                (Path(tmp) / p.name).write_bytes(old[p])
            Path(tmp).rename(directory)
    written = []
    try:
        for p in old:
            if old[p] == new[p]:
                continue
            if p.read_bytes() != old[p]:
                raise RuntimeError("Concurrent update")
            route.write(p, new[p])
            written.append(p)
        if any(p.read_bytes() != new[p] for p in new):
            raise RuntimeError("Verification failed")
    except BaseException:
        for p in reversed(written):
            if p.read_bytes() == new[p]:
                route.write(p, old[p])
        if not undo and all(p.read_bytes() == old[p] for p in old):
            directory.rename(str(directory) + ".failed." + os.urandom(6).hex())
        raise
    if undo:
        directory.rename(str(directory) + ".restored." + os.urandom(6).hex())
    print("ALT_FILES_RESTORED" if undo else "ALT_STAGED_NO_RESTART")


WEB_BACKUP = Path("/root/lastvn-web-exception")


def activate():
    # Require staged, byte-identical files and both services already healthy.
    if not WEB_BACKUP.is_dir():
        raise ValueError("Run web-stage first")
    stage("check", transform=website, backup=WEB_BACKUP)
    for p in route.FILES:
        validate(p, p.read_bytes())
    if not all(route.de.ready(p) for p in route.de.UNITS):
        raise RuntimeError("Services not ready, no restart")
    try:
        route.de.restart(route.de.UNITS)
        for alt in (False, True):
            route.probe(route.de.XRAY, check=verify, alternate=alt)
    except BaseException:
        stage("rollback", transform=website, backup=WEB_BACKUP)
        route.de.restart(route.de.UNITS)
        print("WEB_PREVIOUS_RESTORED")
        raise
    print("WEB_ROUTES_ACTIVE")


if __name__ == "__main__":
    if (
        os.geteuid()
        or not Path("/etc/lastvn-central-de").is_file()
        or sys.argv[1:]
        not in (
            ["stage"],
            ["check"],
            ["rollback"],
            ["web-stage"],
            ["web-activate"],
            ["web-check"],
            ["web-rollback"],
        )
    ):
        sys.exit("DE root: stage | check | rollback")
    os.umask(0o077)
    with open("/run/lock/lastos-admin.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if sys.argv[1] == "web-activate":
            activate()
        elif sys.argv[1].startswith("web-"):
            stage(
                sys.argv[1][4:],
                transform=website,
                backup=WEB_BACKUP,
            )
        else:
            stage(sys.argv[1])
