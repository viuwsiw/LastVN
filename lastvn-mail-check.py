#!/usr/bin/env python3
"""Read-only live check of the LastVN mail and Vision paths."""
import json
from pathlib import Path
import subprocess
import time

CONFIG = Path("/usr/local/etc/xray/config.json")


def output(*args):
    return subprocess.check_output(args, text=True, timeout=5).strip()


def main():
    cfg = json.loads(CONFIG.read_bytes())
    policy = cfg.get("policy", {}).get("levels", {})
    api = json.loads(Path("/etc/lastvn-mail/smtp.json").read_bytes())["api"]
    print("Служба почты:", output("systemctl", "show", "lastvn-mail", "-p", "ActiveState", "--value"))
    print("API почты совпадает с конфигом Xray:", "да" if cfg.get("api", {}).get("listen") == api else "нет")
    pid = int(output("systemctl", "show", "xray", "-p", "MainPID", "--value"))
    if not pid:
        raise ValueError("Основная служба Xray остановлена")
    args = Path(f"/proc/{pid}/cmdline").read_bytes().decode().split("\0")
    for idx, arg in enumerate(args[:-1]):
        if arg in ("-c", "-config", "-confdir"):
            print("Конфигурация работающего Xray:", args[idx + 1])
    ports = {}
    for inbound in cfg["inbounds"]:
        if inbound.get("protocol") != "vless" or not isinstance(inbound.get("port"), int):
            continue
        clients = inbound.get("settings", {}).get("clients", [])
        vision = any(c.get("flow") == "xtls-rprx-vision" for c in clients)
        port = inbound["port"]
        ports[port] = inbound.get("tag", str(port))
        if vision or ports[port] == "lastvn-extra-vision":
            named = sum(bool(c.get("email")) for c in clients)
            tracked = sum(policy.get(str(c.get("level", 0)), {}).get("statsUserOnline") is True for c in clients)
            print(f"Vision, порт {port}: клиентов {len(clients)}, с именем {named}, с учётом онлайна {tracked}")
    if not any(item.get("tag") == "lastvn-extra-vision" for item in cfg["inbounds"]):
        print("Стандартный вход LastVN Vision отсутствует.")
    print("Начни передачу данных. Идёт проверка в течение 12 секунд.", flush=True)
    observed = set()
    named_online = set()
    for i in range(5):
        rows = output("ss", "-Hntp", "state", "established")
        for row in rows.splitlines():
            fields = row.split()
            if len(fields) >= 5 and f"pid={pid}," in row:
                port = fields[2].rsplit(":", 1)[-1]
                if port.isdecimal() and int(port) in ports:
                    observed.add(ports[int(port)])
        response = json.loads(output("/usr/local/bin/xray", "api", "statsgetallonlineusers", "--server=" + api))
        named_online.update(response.get("users") or [])
        if i < 4:
            time.sleep(3)
    print("Входы Xray с TCP-соединениями:", ", ".join(sorted(observed)) or "нет")
    print("Именованных ключей онлайн за проверку:", len(named_online))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as err:
        raise SystemExit(f"Проверка остановилась: {err}")
