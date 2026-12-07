"""Install the NL egress policy into the live configurations and limits generator."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

MAIN = Path("/usr/local/etc/xray/config.json")
GATE = Path("/etc/lastos-limits-egress.json")
LIMITS = Path("/usr/local/sbin/lastos-limits")
XRAY = "/usr/local/bin/xray"
STATE = Path("/var/lib/lastvn-route-original")
NL = "nl-v6"
RU = "ru-v4"


def run(*args):
    subprocess.run(args, check=True)


def preferred_ipv6_policy(cfg):
    rules = cfg["routing"]["rules"]
    def rule(field, value, target):
        return {"type": "field", field: [value], "outboundTag": target}

    old = [rule("ip", "geoip:ru", RU), rule("ip", "2000::/3", "direct"),
           rule("ip", "0.0.0.0/0", RU),
           {"type": "field", "network": "tcp,udp", "outboundTag": "block"}]
    strict = [rule("domain", "regexp:.+", "direct"), old[0], old[1], old[-1]]
    previous = strict[:-1] + [rule("ip", "0.0.0.0/0", "direct"), strict[-1]]
    jitsi = {"type": "field", "ip": ["91.201.248.220/32"], "port": "10000", "network": "udp,tcp", "outboundTag": RU}
    preferred = [jitsi, *previous]
    for suffix in (preferred, previous, strict, old):
        if rules[-len(suffix):] == suffix:
            rules[-len(suffix):] = preferred
            break
    else:
        raise ValueError("Неизвестный порядок правил. Конфигурация сохранена.")

    direct = next(x for x in cfg["outbounds"] if x.get("tag") == "direct")
    settings = direct["settings"]
    settings["targetStrategy"] = "ForceIPv6v4"
    protected = settings["finalRules"][0]["ip"]
    if "0.0.0.0/0" in protected:
        protected.remove("0.0.0.0/0")
        protected.extend(["geoip:private", "100.64.0.0/10", "224.0.0.0/4", "240.0.0.0/4",
                          "198.18.0.0/15", "193.233.250.22/32"])



def transform(cfg, sites, own_ips):
    if any(x["tag"] in (NL, RU) for x in cfg["outbounds"]):
        raise ValueError("Политика уже установлена или теги заняты")
    direct = next(x for x in cfg["outbounds"] if x.get("tag") == "direct")
    if direct["protocol"] != "freedom":
        raise ValueError("Нестандартный direct")
    direct["settings"] = {**direct.get("settings", {}), "targetStrategy": "ForceIPv6",
                          "finalRules": [{"action": "block", "ip": ["0.0.0.0/0", "::/96", "64:ff9b::/96", "fc00::/7", "fe80::/10", "ff00::/8", *own_ips]}]}
    cfg["outbounds"].append({"tag": RU, "protocol": "socks", "settings": {
        "servers": [{"address": "10.203.47.1", "port": 11080}]}})
    routing = cfg.setdefault("routing", {})
    routing["domainStrategy"] = "IPOnDemand"
    rules = routing.setdefault("rules", [])
    if any(r.get("outboundTag") == "direct" for r in rules):
        raise ValueError("Обнаружено явное правило direct. Требуется проверка его приоритета")
    exceptions = set(sites["diagnostics"] + sites["ProxySites"] + sites["additionalNL"] + sites["local"])
    russian = [d for d in sites["DirectSites"] if d not in exceptions]
    def rule(field, values, tag):
        return {"type": "field", field: values, "outboundTag": tag}
    rules.extend([rule("domain", sites["local"], "block"),
                  rule("ip", ["geoip:private", "100.64.0.0/10", *own_ips], "block"),
                  rule("domain", russian, RU),
                  rule("ip", ["geoip:ru"], RU),
                  rule("ip", ["2000::/3"], "direct"),
                  rule("ip", ["0.0.0.0/0"], RU),
                  {"type":"field","network":"tcp,udp","outboundTag":"block"}])
    cfg["dns"] = {**cfg.get("dns", {}), "servers": ["2606:4700:4700::1111", "2001:4860:4860::8888"],
                  "queryStrategy": "UseIP"}
    preferred_ipv6_policy(cfg)
    return json.dumps(cfg, indent=2).encode()


def replace(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        try:
            st = path.stat()
            os.fchown(f.fileno(), st.st_uid, st.st_gid)
            os.fchmod(f.fileno(), st.st_mode & 0o777)
            f.write(data)
            f.flush()
            os.replace(f.name, path)
        finally:
            Path(f.name).unlink(missing_ok=True)


def services():
    if GATE.exists() and subprocess.run(["systemctl","is-active","--quiet","lastos-limits"]).returncode == 0:
        yield "lastos-limits"
    yield "xray"


def restore(units):
    for path in (LIMITS, GATE, MAIN):
        saved = STATE / path.name
        if saved.exists():
            replace(path, saved.read_bytes())
    for unit in units:
        run("systemctl", "restart", unit)


def main():
    units = list(services())
    if sys.argv[1:] == ["rollback"]:
        if not (STATE / MAIN.name).exists():
            raise ValueError("Нет сохранённой конфигурации")
        restore(units)
        shutil.rmtree(STATE)
        return
    if sys.argv[1:]:
        raise ValueError("Для отката используйте rollback")
    run("lastvn-link", "test")
    run("curl", "-6fsS", "--max-time", "12", "--noproxy", "*", "https://api64.ipify.org")
    interfaces = json.loads(subprocess.check_output(["ip","-j","address"]))
    own_ips = [a["local"] for i in interfaces for a in i.get("addr_info", []) if a["scope"] == "global"]
    sites = json.loads(Path(__file__).with_name("sites.json").read_text())
    changes = {}
    for path in (MAIN, GATE):
        if path == GATE and not path.exists():
            continue
        cfg = json.loads(path.read_text())
        if STATE.exists():
            if not (STATE / MAIN.name).exists():
                raise ValueError("Неполная резервная копия")
            previous = json.loads(path.read_text())
            preferred_ipv6_policy(cfg)
            if cfg == previous:
                continue
            changes[path] = json.dumps(cfg, indent=2).encode()
        else:
            changes[path] = transform(cfg, sites, own_ips)
        with tempfile.NamedTemporaryFile(suffix=".json") as f:
            f.write(changes[path])
            f.flush()
            run(XRAY, "run", "-test", "-c", f.name)
    if LIMITS.exists() and not STATE.exists():
        code = LIMITS.read_text()
        anchor = "    return as_json(config), as_json(gateway), as_json(limits)"
        if code.count(anchor) != 1:
            raise ValueError("Неизвестная версия генератора lastos-limits")
        code = code.replace(anchor, """    if any(o.get("tag") == "ru-v4" for o in config["outbounds"]):
        gateway["outbounds"] = [o for o in config["outbounds"] if o.get("tag") in ("direct", "ru-v4", "block")]
        gateway["routing"] = dict(config["routing"], rules=[r for r in config["routing"]["rules"]
            if r.get("outboundTag") in ("direct", "ru-v4", "block") and "inboundTag" not in r and "user" not in r])
        gateway["dns"] = config["dns"]
""" + anchor)
        compile(code, str(LIMITS), "exec")
        changes[LIMITS] = code.encode()
    if not changes:
        print("Приоритет IPv6 уже установлен")
        return
    before = {path: path.read_bytes() for path in changes}
    if not STATE.exists():
        STATE.mkdir(mode=0o700)
        for path in changes:
            shutil.copy2(path, STATE / path.name)
    try:
        for path, data in changes.items():
            replace(path, data)
        for unit in units:
            run("systemctl", "restart", unit)
            run("systemctl", "is-active", "--quiet", unit)
    except BaseException:
        for path, data in before.items():
            replace(path, data)
        for unit in units:
            run("systemctl", "restart", unit)
        raise
    print("Маршрутизация применена на NL")


if __name__ == "__main__":
    main()
