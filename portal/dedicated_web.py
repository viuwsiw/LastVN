"""DE: route the dedicated IPv4:443 directly to the existing portal TLS listener."""
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import split_front as front
import web_address

WEB = "83.141.87.71"
VPN = "92.243.74.67"
BACKUP = Path("/root/lastvn-before-dedicated-web.cfg")


def render(source):
    base = front.domain.front((HERE / "front.cfg").read_text())
    if source not in (base, front.render(base, front.LUA)):
        raise ValueError("Unknown HAProxy configuration")
    anchor = "    tcp-request inspect-delay 5s\n"
    target = source.replace(anchor, anchor + f"    tcp-request content accept if {{ dst {WEB} }}\n")
    return target.replace("    use_backend portal if", f"    use_backend lastvn_ru if {{ dst {WEB} }}\n    use_backend portal if", 1)


def preflight():
    interfaces = json.loads(subprocess.check_output(["ip","-j","-4","addr","show"]))
    if WEB not in web_address.candidates(interfaces):
        sys.exit("WEB_IP_NOT_ASSIGNED 83.141.87.71 KEEP_DNS")
    if not any(a.get("local")==VPN for d in interfaces for a in d.get("addr_info",[])):
        sys.exit("EXPECTED_DE_IP_MISSING KEEP_DNS")
    page = Path("/opt/lastvn-portal/index.html").read_bytes()
    for ip in (VPN, WEB):
        for port in (443,19443):
            web_address.verify(ip,port,page)
            print("LOCAL_TLS_API_OK", ip,port,flush=True)


def install(mode):
    path = front.domain.FRONT
    for p in (path,BACKUP):
        if p.is_symlink() or (p.exists() and
                (not p.is_file() or p.stat().st_uid or p.stat().st_mode & 0o022)):
            raise ValueError("Unsafe file")
    current = path.read_text()
    original = BACKUP.read_text() if BACKUP.exists() else current
    dedicated = render(original)
    if current not in (original,dedicated):
        raise ValueError("HAProxy changed since backup. No changes.")
    undo = mode=="rollback"
    target = original if undo else dedicated
    front.validate(target)
    if not undo:
        preflight()
        if mode=="check":
            print("LOCAL_CHECK_OK EXTERNAL_CHECK_REQUIRED")
            return
    if current==target:
        print("ALREADY_CONFIGURED")
        return
    if not BACKUP.exists():
        front.write(BACKUP,original,0o600)
    if path.read_text()!=current:
        raise RuntimeError("Concurrent edit")
    front.write(path,target,0o644)
    try:
        front.restart()
        if not undo:
            preflight()
        else:
            front.verify()
    except BaseException:
        if path.read_text()==target:
            front.write(path,current,0o644)
            front.restart()
            print("PREVIOUS_FRONT_RESTORED")
        raise
    print("WEB_FRONT_RESTORED" if undo else "WEB_IP_READY EXTERNAL_CHECK_REQUIRED")


if __name__=="__main__":
    if os.geteuid() or not Path("/etc/lastvn-central-de").is_file() or sys.argv[1:] not in (["apply"],["check"],["rollback"]):
        sys.exit("DE root: check | apply | rollback")
    os.umask(0o077)
    with open("/run/lock/lastos-admin.lock","a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        install(sys.argv[1])
