#!/usr/bin/env python3
"""Stage a dedicated WireGuard link and an IPv4 SOCKS egress for LastVN."""
import base64
import fcntl
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

IFACE = "lv-ru"
WG = "wg-quick@" + IFACE
RU = "193.233.250.22"
NL = "213.108.21.54"
INNER = {"ru": "10.203.47.1", "nl": "10.203.47.2"}
PORT = 51871
SOCKS = 11080
DIR = Path("/etc/lastvn-link")
CLI = Path("/usr/local/sbin/lastvn-link")
CONF = Path("/etc/wireguard") / (IFACE + ".conf")
UNIT = Path("/etc/systemd/system/lastvn-ru-egress.service")
XRAY = "/usr/local/bin/xray"
MARKER = "# Managed by lastvn-link\n"


def run(*args, **kwargs):
    return subprocess.run(list(map(str, args)), text=True, check=True, **kwargs)


def output(*args, **kwargs):
    return run(*args, capture_output=True, **kwargs).stdout.strip()


def put(path, text, mode):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
    try:
        tmp.write_text(text)
        tmp.chmod(mode)
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def egress():
    # Match the actual dial destination, including literal addresses and DNS results.
    blocked = ["::/0", "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
               "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16",
               "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4", RU + "/32", NL + "/32"]
    return {"log":{"loglevel":"warning","access":"none"},
            "inbounds":[{"listen":INNER["ru"], "port":SOCKS, "protocol":"socks",
                         "settings":{"auth":"noauth","udp":True,"ip":INNER["ru"]}}],
            "outbounds":[{"protocol":"freedom","sendThrough":RU,
                          "settings":{"targetStrategy":"ForceIPv4",
                                      "finalRules":[{"action":"block","ip":blocked}]}}]}


def init(role):
    if role not in INNER:
        raise ValueError("Укажи ru или nl")
    if not shutil.which("wg") or not shutil.which("wg-quick") or (role=="ru" and not shutil.which("iptables")):
        run("apt-get","update","-qq")
        packages = ["wireguard-tools"] + (["iptables"] if role=="ru" else [])
        run("apt-get","install","-y","--no-install-recommends",*packages)
    if role=="ru" and not os.access(XRAY, os.X_OK):
        raise ValueError("На RU нужен Xray из установки LastVN")
    public = RU if role=="ru" else NL
    addresses = json.loads(output("ip","-j","-4","addr","show"))
    if not any(addr.get("local")==public for dev in addresses for addr in dev.get("addr_info", [])):
        raise ValueError(f"На интерфейсах этого VPS не найден ожидаемый адрес {public}")
    role_file = DIR / "role"
    if role_file.exists() and role_file.read_text().strip() != role:
        raise ValueError("Этот VPS уже подготовлен для другой роли")
    put(role_file, role, 0o600)
    key = DIR / "private"
    if not key.exists():
        put(key, output("wg","genkey")+"\n", 0o600)
    put(CLI,Path(__file__).read_text(),0o755)
    print("Публичный ключ " + role.upper() + ": " + output("wg","pubkey",input=key.read_text()))


def firewall(up):
    rules = [["-s",NL,"-d",RU,"-p","udp","--dport",str(PORT),"-j","ACCEPT"]]
    for proto in ("tcp","udp"):
        match = ["-d",INNER["ru"],"-p",proto,"--dport",str(SOCKS)]
        rules.extend([["!", "-i", IFACE,*match,"-j","DROP"],
                      ["-i",IFACE,"-s",INNER["nl"],*match,"-j","ACCEPT"]])
    for rule in rules:
        rule = rule[:-2] + ["-m","comment","--comment","lastvn-ru-link"] + rule[-2:]
        check = subprocess.run(["iptables","-w","5","-C","INPUT",*rule],capture_output=True)
        if check.returncode not in (0,1):
            raise ValueError("Невозможно проверить INPUT в iptables")
        if up and check.returncode:
            run("iptables","-w","5","-I","INPUT","1",*rule)
        if not up and not check.returncode:
            run("iptables","-w","5","-D","INPUT",*rule)


def wg_config(role, private, peer):
    other = "ru" if role=="nl" else "nl"
    lines = [MARKER.rstrip(),"[Interface]",f"Address = {INNER[role]}/32",f"PrivateKey = {private}"]
    if role=="ru":
        lines.extend([f"ListenPort = {PORT}", f"PostUp = {CLI} firewall-up", f"PostDown = {CLI} firewall-down"])
    lines.extend(["","[Peer]",f"PublicKey = {peer}",f"AllowedIPs = {INNER[other]}/32"])
    if role=="nl":
        lines.extend([f"Endpoint = {RU}:{PORT}","PersistentKeepalive = 25"])
    return "\n".join(lines)+"\n"


def peer(role):
    remote = input("Вставь публичный ключ второго VPS и нажми Enter: ").strip()
    if len(base64.b64decode(remote,validate=True))!=32:
        raise ValueError("Неверная длина ключа")
    private = (DIR/"private").read_text()
    if remote in (private.strip(),output("wg","pubkey",input=private)):
        raise ValueError("Нужен публичный ключ второго VPS")
    config = wg_config(role,private.strip(),remote)
    if CONF.exists() and CONF.read_text()!=config:
        raise ValueError(f"{CONF} уже содержит другую конфигурацию")
    if not CONF.exists():
        if subprocess.run(["ip","link","show",IFACE],capture_output=True).returncode==0:
            raise ValueError("Имя интерфейса уже используется")
        dest = INNER["ru" if role=="nl" else "nl"]
        routes = output("ip","-4","route","show","match",dest+"/32").splitlines()
        if any(not line.startswith("default ") for line in routes):
            raise ValueError("Подсеть туннеля пересекается с существующим маршрутом")
    unit_text = MARKER + f"""[Unit]
Description=LastVN RU IPv4 egress over WireGuard
BindsTo={WG}.service
After={WG}.service
PartOf={WG}.service

[Service]
DynamicUser=yes
LoadCredential=egress.json:{DIR}/egress.json
ExecStart={XRAY} run -c %d/egress.json
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes

[Install]
WantedBy=multi-user.target
"""
    if role=="ru":
        if UNIT.exists() and UNIT.read_text()!=unit_text:
            raise ValueError("Имя службы уже используется")
        put(DIR/"egress.json",json.dumps(egress(),indent=2),0o600)
        run(XRAY,"run","-test","-c",DIR/"egress.json")
    CONF.parent.mkdir(mode=0o700,exist_ok=True)
    put(CONF,config,0o600)
    if role=="ru":
        put(UNIT,unit_text,0o644)
    run("systemctl","daemon-reload")
    run("systemctl","enable","--now",WG)
    if role=="ru":
        run("systemctl","enable","--now",UNIT.name)
    print("Настройка " + role.upper() + " применена.")


def test():
    route = output("ip","-4","route","get",INNER["ru"]).split()
    if "dev" not in route or route[route.index("dev")+1]!=IFACE:
        raise ValueError("Маршрут к RU через lv-ru отсутствует")
    addr = output("curl","-fsS","--connect-timeout","6","--max-time","15","--noproxy","",
                  "--socks5-hostname",f'{INNER["ru"]}:{SOCKS}',"https://api.ipify.org")
    if addr!=RU:
        raise ValueError("Адрес выхода отличается от ожидаемого RU IPv4")
    print("NL → WireGuard → RU: " + addr)


def stop(role):
    if role=="ru" and UNIT.exists() and UNIT.read_text().startswith(MARKER):
        run("systemctl","disable","--now",UNIT.name)
    if CONF.exists() and CONF.read_text().startswith(MARKER):
        run("systemctl","disable","--now",WG)
        if role=="ru":
            firewall(False)


def main(args):
    if os.geteuid():
        raise ValueError("Запусти от root")
    DIR.mkdir(mode=0o700,exist_ok=True)
    if args in (["firewall-up"],["firewall-down"]):
        firewall(args==["firewall-up"])
        return
    with open(DIR/"lock","a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        if len(args)==2 and args[0]=="init":
            init(args[1])
            return
        role=(DIR/"role").read_text().strip()
        if args==["peer"]:
            peer(role)
        elif args==["test"] and role=="nl":
            test()
        elif args==["stop"]:
            stop(role)
        else:
            raise ValueError("Использование: init ru|nl, peer, test (на NL), stop")


if __name__=="__main__":
    try:
        main(sys.argv[1:])
    except (ValueError,OSError,subprocess.CalledProcessError) as error:
        sys.exit(str(error))
