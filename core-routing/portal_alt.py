"""Stage DE web routes. Explicit web-activate or web-apply restarts running services."""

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


def domain_website(path, body):
    """Upgrade a known DE installation with either one or both TLS rules."""
    if path == route.GEN:
        key = (
            b'("direct", "ru-v4", "block", "lastvn-portal-tls", "lastvn-portal-19443")'
        )
        if body.count(key) == 2:
            return body
        if route.TAG.encode() not in body:
            body = route.generator(body)
        return candidate(path, body)
    cfg = json.loads(body)
    rules = cfg["routing"]["rules"]
    if route.WEB_DIRECT in rules:
        # Validate a complete installation against the same strict upgrade path.
        reduced = json.loads(body)
        prior = reduced["routing"]["rules"]
        prior.remove(route.WEB_DIRECT)
        if route.WEB_DIRECT in prior:
            raise ValueError("Duplicate portal route")
        i = prior.index(route.WEB_RULES[0])
        if prior[i:i+2] != route.WEB_RULES:
            raise ValueError("Incomplete web rules")
        prior[i:i+2] = [route.RULE,route.ALT_RULE]
        if json.loads(domain_website(path,json.dumps(reduced).encode())) != cfg:
            raise ValueError("Unexpected portal order")
        return body
    if not any(o.get("tag")==route.TAG for o in cfg["outbounds"]):
        route.configure(cfg)
        body=json.dumps(cfg).encode()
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


def website(path, body):
    """Keep the original accounting prefix and both validated local TLS exits."""
    if path == route.GEN:
        return domain_website(path, body)
    original = json.loads(body)
    cfg = json.loads(body)
    rules = cfg["routing"]["rules"]
    if any(rule in rules for rule in route.WEB_IP_RULES):
        start = rules.index(route.WEB_RULES[0])
        if rules[start:start+4] != route.WEB_RULES + route.WEB_IP_RULES:
            raise ValueError("Unexpected portal address rules")
        del rules[start+2:start+4]
    # Validate v1/v2 configurations before adding the IP-only fallback.
    cfg = json.loads(domain_website(path, json.dumps(cfg).encode()))
    rules = cfg["routing"]["rules"]
    pos = rules.index(route.WEB_RULES[0]) + len(route.WEB_RULES)
    rules[pos:pos] = route.WEB_IP_RULES
    dns = cfg.setdefault("dns", {})
    hosts = dns.setdefault("hosts", {})
    for key in route.WEB_NAMES:
        name = key.removeprefix("full:")
        for alias in (name, key):
            if alias in hosts and hosts[alias] not in (route.WEB_IPV4, [route.WEB_IPV4]):
                raise ValueError("Custom portal DNS mapping preserved")
        if name not in hosts and key not in hosts:
            hosts[name] = route.WEB_IPV4
    if cfg == original:
        return body
    return json.dumps(cfg, ensure_ascii=False, indent=2).encode()


def stage(mode, *, transform=candidate, backup=None, expected=None):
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
    if expected is not None and old != expected:
        raise RuntimeError("Concurrent update")
    archive = None
    if directory.exists():
        before = {p: (directory / p.name).read_bytes() for p in old}
        after = {p: transform(p, before[p]) for p in old}
        if old == after:
            if not undo:
                print("ALT_ALREADY_STAGED")
                return True
            new = before
        elif mode == "stage" and transform is website and expected is not None:
            # Only web-apply may rebase. Never replay a stale snapshot on rollback.
            new = {p: transform(p, old[p]) for p in old}
            if new == old:
                print("WEB_RULES_PRESENT_NO_RESTART")
                return False
            archive = directory.with_name(directory.name + ".previous." + os.urandom(8).hex())
        else:
            raise ValueError("Files changed since staging")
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
            if any(p.read_bytes() != old[p] for p in old):
                raise RuntimeError("Concurrent update")
            if archive:
                directory.rename(archive)
                print("WEB_BACKUP_ARCHIVED", archive, flush=True)
            try:
                Path(tmp).rename(directory)
            except BaseException:
                if archive and not directory.exists():
                    archive.rename(directory)
                raise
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
    return True


WEB_BACKUP = Path("/root/lastvn-web-exception-v4")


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
    (WEB_BACKUP / ".activated").touch(mode=0o600)
    print("WEB_ROUTES_ACTIVE")


def apply_web():
    # Keep a staged update retryable if the previous run stopped before activation.
    marker = WEB_BACKUP / ".activated"
    changed = False
    snapshot = {}
    for path in route.FILES:
        before = path.read_bytes()
        snapshot[path] = before
        after = website(path, before)
        if path != route.GEN:
            for inbound in json.loads(after)["inbounds"]:
                if inbound.get("protocol") in ("vless","vmess","trojan","shadowsocks"):
                    sniff = inbound.get("sniffing", {})
                    if not sniff.get("enabled") or "tls" not in sniff.get("destOverride",[]) or sniff.get("metadataOnly"):
                        raise ValueError("TLS sniffing unavailable. Custom inbound preserved")
        changed |= before != after
    if not changed and (marker.exists() or not WEB_BACKUP.exists()):
        for alt in (False, True):
            route.probe(route.de.XRAY, check=verify, alternate=alt)
        print("WEB_RULES_PRESENT_NO_RESTART")
        return
    if not all(route.de.ready(p) for p in route.de.UNITS):
        raise RuntimeError("Services not ready, no changes")
    if stage("stage", transform=website, backup=WEB_BACKUP, expected=snapshot):
        activate()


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
            ["web-apply"],
            ["web-activate"],
            ["web-check"],
            ["web-rollback"],
        )
    ):
        sys.exit("DE root: stage | check | rollback")
    os.umask(0o077)
    with open("/run/lock/lastos-admin.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if sys.argv[1] == "web-apply":
            apply_web()
        elif sys.argv[1] == "web-activate":
            activate()
        elif sys.argv[1].startswith("web-"):
            stage(
                sys.argv[1][4:],
                transform=website,
                backup=WEB_BACKUP,
            )
        else:
            stage(sys.argv[1])
