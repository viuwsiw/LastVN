#!/usr/bin/env python3
"""LastVN disconnect notifications for the Netherlands VPS."""
import argparse
import getpass
import json
import os
import re
import smtplib
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from pathlib import Path

XRAY = "/usr/local/bin/xray"
CONFIG = Path("/usr/local/etc/xray/config.json")
MAIL = Path("/etc/lastvn-mail")
COMMAND = Path("/usr/local/sbin/lastvn-mail")
UNIT = Path("/etc/systemd/system/lastvn-mail.service")
DB = Path("/var/lib/lastvn-mail/pending.sqlite")
SNAPSHOT = Path("/run/lastvn-mail/status.json")
DEVICES = Path("/etc/lastvn-mail-devices.json")
ROUTES = Path("/run/lastvn-mail-routes/ports.json")
ROUTE_UNIT = UNIT.with_name("lastvn-mail-routes.service")
ROUTE_PATH = UNIT.with_name("lastvn-mail-routes.path")
ROUTE_UNIT_TEXT = """[Unit]
Description=Refresh LastVN per-user port lookup
After=lastvn-mail.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/lastvn-mail refresh-routes
"""
ROUTE_PATH_TEXT = """[Unit]
Description=Watch for LastVN user routing changes

[Path]
PathChanged=/usr/local/etc/xray/config.json

[Install]
WantedBy=multi-user.target
"""
UNIT_TEXT = """[Unit]
Description=LastVN client disconnect notifications
After=xray.service network-online.target
Wants=network-online.target

[Service]
DynamicUser=yes
User=lastvn-mail
SupplementaryGroups=lastvn-mail-read
ExecStartPre=+/usr/local/sbin/lastvn-mail refresh-routes
RuntimeDirectory=lastvn-mail
RuntimeDirectoryMode=0700
StateDirectory=lastvn-mail
StateDirectoryMode=0700
LoadCredential=smtp.json:/etc/lastvn-mail/smtp.json
ExecStart=/usr/local/sbin/lastvn-mail watch
Restart=on-failure
RestartSec=10
NoNewPrivileges=yes
ProtectHome=yes
ProtectSystem=strict
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
"""


def connect(cfg):
    smtp = smtplib.SMTP_SSL("smtp.yandex.ru", 465, timeout=15, context=ssl.create_default_context())
    try:
        smtp.login(cfg["mail"], cfg["password"])
    except BaseException:
        smtp.close()
        raise
    return smtp


def send(cfg, subject, body, message_id):
    message = EmailMessage()
    message["From"] = message["To"] = cfg["mail"]
    message["Subject"] = subject
    message["Date"] = formatdate(localtime=True)
    message["Message-ID"] = message_id
    message.set_content(body)
    with connect(cfg) as smtp:
        smtp.send_message(message)


def read_cfg():
    directory = Path(os.environ.get("CREDENTIALS_DIRECTORY", MAIL))
    return json.loads((directory / "smtp.json").read_bytes())


def online(address):
    raw = subprocess.check_output([XRAY, "api", "statsgetallonlineusers", "--server="+address,
                                   "--timeout=3"], timeout=5, stderr=subprocess.DEVNULL)
    names = json.loads(raw).get("users", [])
    if names is None:
        names = []
    if not isinstance(names, list):
        raise ValueError("Unexpected Xray stats response")
    found = set()
    for name in names:
        if isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", name):
            found.add(name)
            continue
        if not isinstance(name, str) or not name.startswith("user>>>") or not name.endswith(">>>online"):
            raise ValueError("Unexpected Xray online identifier")
        found.add(name[7:-9])
    return found


def traffic_activity(address, baseline):
    raw = subprocess.check_output([XRAY, "api", "statsquery", "--server=" + address,
                                   "-pattern", "user>>>", "--timeout=2"], timeout=3,
                                  stderr=subprocess.DEVNULL)
    counters = {}
    for stat in json.loads(raw).get("stat") or []:
        parts = stat["name"].split(">>>")
        if len(parts) == 4 and parts[0] == "user" and parts[2] == "traffic":
            counters[(parts[1], parts[3])] = int(stat.get("value", 0))
    previous = baseline.get(address)
    baseline[address] = counters
    if previous is None:
        return set()
    return {key[0] for key, value in counters.items() if value > previous.get(key, 0)}


def route_map(config):
    destinations = {}
    for outbound in config.get("outbounds", []):
        tag = outbound.get("tag", "")
        if not tag.startswith("lastos-limit-") or outbound.get("protocol") != "vless":
            continue
        peers = outbound.get("settings", {}).get("vnext", [])
        if len(peers) == 1 and peers[0]["address"] == "127.0.0.1":
            destinations[tag] = int(peers[0]["port"])
    ports = {}
    for rule in config.get("routing", {}).get("rules", []):
        tag = rule.get("outboundTag")
        if tag in destinations and rule.get("user") == [tag.removeprefix("lastos-limit-")]:
            port = str(destinations[tag])
            name, = rule["user"]
            if port in ports and ports[port] != name:
                raise ValueError("Один внутренний порт назначен разным ключам")
            ports[port] = name
    return ports


def publish_routes():
    import grp
    # Only export per-key port numbers. Keep the Xray configuration root-only.
    group = grp.getgrnam("lastvn-mail-read").gr_gid
    ROUTES.parent.mkdir(mode=0o711, exist_ok=True)
    ROUTES.parent.chmod(0o711)
    config = json.loads(CONFIG.read_bytes())
    ports = route_map(config)
    def keys(document):
        return sorted({u["email"] for i in document.get("inbounds", [])
                       for u in i.get("settings", {}).get("clients", []) if u.get("email")})
    ws = Path("/etc/lastvn-ws/config.json")
    scopes = {"xray": keys(config), "meters": sorted(set(ports.values())),
              "ws": keys(json.loads(ws.read_bytes())) if ws.is_file() else []}
    write(ROUTES.with_name("sources.json"), json.dumps(scopes), 0o640, (0, group))
    write(ROUTES, json.dumps(ports), 0o640, (0, group))


def meter_online():
    ports = json.loads(ROUTES.read_bytes())
    if not ports:
        return set()
    rows = subprocess.check_output(
        ["ss", "-Htn4", "state", "established", "src", "127.0.0.1", "dst", "127.0.0.1"],
        text=True, timeout=3)
    users = set()
    for row in rows.splitlines():
        # ss -Htn state established: Recv-Q Send-Q Local-address:port Peer-address:port
        endpoint = row.split()[2]
        port = endpoint.rsplit(":", 1)[-1]
        if port in ports:
            users.add(ports[port])
    return users


POLL_SECONDS = 3
CONFIRM_SECONDS = 120
MOSCOW = timezone(timedelta(hours=3))


@dataclass
class Session:
    first_seen: str
    missing_at: str = ""
    missing_since: float = 0


class Disconnects:
    def __init__(self):
        self.seen = {}

    def interrupted(self):
        # Keep the last known clients, but require a new uninterrupted offline interval.
        for session in self.seen.values():
            session.missing_at = ""
            session.missing_since = 0

    def update(self, users, now, stamp, uncertain=()):
        for name in users:
            session = self.seen.get(name)
            if session is None or session.missing_at:
                self.seen[name] = Session(stamp)
        expired = []
        for name, session in list(self.seen.items()):
            if name in users:
                continue
            if uncertain is None or name in uncertain:
                session.missing_at = ""
                continue
            if not session.missing_at:
                session.missing_at = stamp
                session.missing_since = now
            elif now - session.missing_since >= CONFIRM_SECONDS:
                expired.append((name, session.first_seen, session.missing_at))
                del self.seen[name]
        return expired


def report(nick, stamp, first_seen=None, missing_at=None):
    def local(value):
        return datetime.fromisoformat(value).astimezone(MOSCOW).strftime("%d.%m.%Y %H:%M:%S")

    lines = [f"Клиент «{nick}», сервер в Нидерландах.", "Время московское.", ""]
    if first_seen and missing_at:
        lines.extend([f"{local(first_seen)} — сервер увидел активное соединение.",
                      f"{local(missing_at)} — последнее соединение исчезло."])
    else:
        lines.append("Для этого события сохранилось только время подтверждения.")
    lines.append(f"{local(stamp)} — отключение подтверждено: соединений не было две минуты.")
    return "\n".join(lines)


def prepare_queue(db):
    db.execute("CREATE TABLE IF NOT EXISTS pending(id TEXT PRIMARY KEY, nick TEXT, stamp TEXT)")
    columns = {row[1] for row in db.execute("PRAGMA table_info(pending)")}
    for name in ("first_seen", "missing_at"):
        if name not in columns:
            db.execute(f"ALTER TABLE pending ADD COLUMN {name} TEXT")
    db.commit()


def deliver(cfg):
    with sqlite3.connect(DB) as db:
        while True:
            row = db.execute("SELECT id, nick, stamp, first_seen, missing_at FROM pending ORDER BY rowid LIMIT 1").fetchone()
            if row:
                identifier, nick, stamp, first_seen, missing_at = row
                try:
                    send(cfg, "LastVN — клиент отключился: " + nick,
                         report(nick, stamp, first_seen, missing_at) + "\nУстройство: " + device_labels().get(nick, "не подписано"), identifier)
                except (OSError, smtplib.SMTPException) as exc:
                    print("SMTP retry in 5 minutes:", type(exc).__name__, file=sys.stderr, flush=True)
                    time.sleep(300)
                    continue
                with db:
                    db.execute("DELETE FROM pending WHERE id=?", (identifier,))
            else:
                time.sleep(10)


def watch():
    cfg = read_cfg()
    with sqlite3.connect(DB) as db:
        prepare_queue(db)
        worker = threading.Thread(target=deliver, args=(cfg,), daemon=True)
        worker.start()
        samples = {}
        baseline = {}
        polling_error = False
        epoch = None
        state = Disconnects()
        while worker.is_alive():
            moving = set()
            started = time.monotonic()
            try:
                try:
                    generation = subprocess.check_output(
                        ["systemctl", "show", "xray", "-p", "InvocationID", "--value"],
                        text=True, timeout=2, stderr=subprocess.DEVNULL).strip()
                except (subprocess.SubprocessError, OSError):
                    generation = ""
                if generation and generation != epoch:
                    epoch, state = generation, Disconnects()
                    samples.clear()
                    baseline.clear()
                users = active_keys(cfg, samples)
                for addr in filter(None, (cfg["api"], cfg.get("ws_api"))):
                    try:
                        moving.update(traffic_activity(addr, baseline))
                    except (OSError, ValueError, subprocess.SubprocessError):
                        baseline.pop(addr, None)
                # A transfer can keep a known session alive. Silence alone cannot prove
                # that a key seen only through byte counters has disconnected.
                users.update(moving.intersection(state.seen))
                if polling_error:
                    print("Опрос Xray восстановлен.", flush=True)
                    polling_error = False
                stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
                with db:
                    uncertain = uncertain_keys(samples)
                    for nick, first_seen, missing_at in state.update(users, time.monotonic(), stamp, uncertain):
                        db.execute("INSERT INTO pending(id,nick,stamp,first_seen,missing_at) VALUES(?,?,?,?,?)",
                                   (make_msgid(), nick, stamp, first_seen, missing_at))
            except (subprocess.SubprocessError, OSError, ValueError) as exc:
                if not polling_error:
                    print("Не удалось опросить Xray:", type(exc).__name__, file=sys.stderr, flush=True)
                polling_error = True
                state.interrupted()
            snapshot(samples, state, datetime.now(timezone.utc).isoformat(timespec="seconds"), polling_error, moving)
            time.sleep(max(0.1, POLL_SECONDS - (time.monotonic() - started)))
        raise RuntimeError("Mail worker stopped")


def write(path, data, mode, owner=None):
    if isinstance(data, str):
        data = data.encode()
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
    try:
        tmp.write_bytes(data)
        if owner:
            os.chown(tmp, *owner)
        tmp.chmod(mode)
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def configure(config, listen="127.0.0.1:19085"):
    api = config.setdefault("api", {"tag":"lastvn-mail-api", "listen":listen, "services":[]})
    if not re.fullmatch(r"127\.0\.0\.1:[0-9]+", api.get("listen","")):
        raise ValueError("Existing Xray API requires a separate compatibility check")
    if "StatsService" not in api["services"]:
        api["services"].append("StatsService")
    config.setdefault("stats", {})
    levels = config.setdefault("policy", {}).setdefault("levels", {})
    clients = [client for inbound in config["inbounds"] if inbound.get("protocol") == "vless"
               for client in inbound["settings"].get("clients", [])]
    names = {client["id"]: client["email"] for client in clients if client.get("id") and client.get("email")}
    for client in clients:
        if not client.get("email") and client.get("id") in names:
            client["email"] = names[client["id"]]
    for level in {"0", *(str(user.get("level", 0)) for user in clients)}:
        levels.setdefault(level, {}).update(statsUserOnline=True, statsUserUplink=True, statsUserDownlink=True)
    return api["listen"]


def setup_local_transports(main, cfg):
    site = Path("/etc/nginx/conf.d/lastvn-ws.conf")
    ws = Path("/etc/lastvn-ws/config.json")
    configs = [main]
    legacy = ws.is_file() and subprocess.run(
        ["systemctl", "is-active", "--quiet", "lastvn-ws"]).returncode == 0
    main_names = {u["id"]: u["email"] for i in main["inbounds"]
                  for u in i.get("settings", {}).get("clients", []) if u.get("email") and u.get("id")}
    changes = {}
    if legacy:
        extra = json.loads(ws.read_bytes())
        for inbound in extra["inbounds"]:
            for index, user in enumerate(inbound.get("settings", {}).get("clients", []), 1):
                if not user.get("email"):
                    user["email"] = main_names.get(user["id"], f"LastVN-WS-shared-{index}")
        address = configure(extra, "127.0.0.1:19086")
        if address == cfg["api"]:
            raise ValueError("WS и основной Xray используют один адрес API")
        cfg["ws_api"] = address
        configs.append(extra)
        if extra != json.loads(ws.read_bytes()):
            with tempfile.NamedTemporaryFile(mode="w", suffix=".json") as tmp:
                json.dump(extra, tmp)
                tmp.flush()
                subprocess.run([XRAY, "run", "-test", "-c", tmp.name], check=True)
            changes[ws] = json.dumps(extra, indent=2) + "\n"
    else:
        cfg.pop("ws_api", None)
    if site.is_file():
        ports = {str(i["port"]) for c in configs for i in c["inbounds"]
                 if i.get("protocol") == "vless" and i.get("listen") == "127.0.0.1"}
        # Xray excludes 127.0.0.1 from online counts. Use a distinct local source
        # only for nginx connections to these authenticated VLESS backends.
        original = site.read_text()
        lines = []
        for line in original.splitlines(keepends=True):
            match = re.fullmatch(r"(\s*)(proxy|grpc)_pass (?:http|grpc)://127\.0\.0\.1:(\d+);\s*", line)
            if match and match[3] in ports:
                directive = f"{match[1]}{match[2]}_bind 127.0.0.2;\n"
                if not lines or lines[-1] != directive:
                    lines.append(directive)
            lines.append(line)
        if "".join(lines) != original:
            changes[site] = "".join(lines)
    originals = {}
    try:
        for path, data in changes.items():
            st = path.stat()
            originals[path] = path.read_bytes(), st.st_mode & 0o777, (st.st_uid, st.st_gid)
            write(path, data, *originals[path][1:])
        if site in changes:
            subprocess.run(["nginx", "-t"], check=True)
        if ws in changes:
            subprocess.run(["systemctl", "restart", "lastvn-ws"], check=True)
        if legacy:
            for n in range(10):
                try:
                    online(cfg["ws_api"])
                    break
                except (OSError, ValueError, subprocess.SubprocessError):
                    if n == 9:
                        raise
                    time.sleep(.5)
        if site in changes:
            subprocess.run(["systemctl", "reload", "nginx"], check=True)
    except BaseException:
        for path, args in originals.items():
            write(path, *args)
        if ws in originals:
            subprocess.run(["systemctl", "restart", "lastvn-ws"])
        if site in originals:
            subprocess.run(["systemctl", "reload", "nginx"])
        raise


def active_keys(cfg, samples=None):
    readers = {"xray": (online, (cfg["api"],)), "meters": (meter_online, ())}
    if cfg.get("ws_api"):
        readers["ws"] = (online, (cfg["ws_api"],))
    combined = set()
    for source, (reader, args) in readers.items():
        try:
            current = reader(*args)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            if samples is None:
                raise
            previous, failed = samples.get(source, (set(), False))
            if not failed:
                print(f"Источник {source} недоступен: {type(error).__name__}", file=sys.stderr, flush=True)
            if isinstance(error, subprocess.CalledProcessError):
                reason = f"команда {Path(error.cmd[0]).name}, код {error.returncode}"
            elif isinstance(error, subprocess.TimeoutExpired):
                reason = "истекло время ожидания"
            else:
                reason = str(error)[:160]
            samples[source] = previous, reason or type(error).__name__
        else:
            if samples is not None:
                samples[source] = current, False
            combined.update(current)
    return combined


def install(mail, new_password=False):
    if os.geteuid():
        raise ValueError("Run as root")
    if not re.fullmatch(r"[A-Za-z0-9_.+-]+@yandex\.ru", mail):
        raise ValueError("Expected a Yandex email address")
    orig = CONFIG.read_bytes()
    config = json.loads(orig)
    address = configure(config)
    saved = MAIL / "smtp.json"
    cfg = json.loads(saved.read_bytes()) if saved.is_file() else {}
    if new_password or cfg.get("mail") != mail or not cfg.get("password"):
        cfg = {"mail": mail, "password": getpass.getpass("Пароль приложения Яндекса (для Почты): ")}
        with connect(cfg):
            pass
    cfg["api"] = address
    with tempfile.NamedTemporaryFile(mode="w",suffix=".json") as tmp:
        json.dump(config,tmp)
        tmp.flush()
        subprocess.run([XRAY,"run","-test","-c",tmp.name],check=True)
    MAIL.mkdir(mode=0o700, exist_ok=True)
    changed = config != json.loads(orig)
    st = CONFIG.stat()
    if changed:
        write(CONFIG, json.dumps(config,indent=2)+"\n",st.st_mode & 0o777,(st.st_uid, st.st_gid))
    try:
        if changed:
            subprocess.run(["systemctl","restart","xray"],check=True)
        for i in range(10):
            try:
                online(address)
                break
            except (OSError, subprocess.SubprocessError, ValueError):
                if i == 9:
                    raise
                time.sleep(.5)
    except BaseException:
        if changed:
            write(CONFIG,orig,st.st_mode & 0o777,(st.st_uid,st.st_gid))
            subprocess.run(["systemctl","restart","xray"])
        raise
    setup_local_transports(config, cfg)
    write(MAIL / "smtp.json",json.dumps(cfg),0o600)
    write(COMMAND,Path(__file__).read_bytes(),0o755)
    import grp
    try:
        grp.getgrnam("lastvn-mail-read")
    except KeyError:
        subprocess.run(["groupadd", "--system", "lastvn-mail-read"], check=True)
    write(ROUTE_UNIT, ROUTE_UNIT_TEXT, 0o644)
    write(ROUTE_PATH, ROUTE_PATH_TEXT, 0o644)
    write(UNIT,UNIT_TEXT,0o644)
    for args in (["daemon-reload"],["enable",UNIT.name,ROUTE_PATH.name],["restart",UNIT.name],["restart",ROUTE_PATH.name],["is-active","--quiet",UNIT.name]):
        subprocess.run(["systemctl",*args],check=True)
    print("LastVN mail OK")


def registered_keys():
    names = set()
    for path in (CONFIG, Path("/etc/lastvn-ws/config.json")):
        if path.is_file():
            for inbound in json.loads(path.read_bytes()).get("inbounds", []):
                for client in inbound.get("settings", {}).get("clients", []):
                    if client.get("email"):
                        names.add(client["email"])
    return names


def device_labels():
    try:
        return json.loads(DEVICES.read_bytes())
    except FileNotFoundError:
        return {}


def set_device(nick, label):
    import fcntl
    import grp
    if os.geteuid():
        raise ValueError("Запусти от root")
    if nick not in registered_keys():
        raise ValueError("Такого ключа нет. Имена ключей показывает lastvn-mail status.")
    label = label.strip()
    if not label.isprintable() or not 1 <= len(label) <= 80:
        raise ValueError("Имя устройства: от 1 до 80 печатных символов")
    with open("/run/lock/lastvn-device.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        labels = device_labels()
        labels[nick] = label
        write(DEVICES, json.dumps(labels, ensure_ascii=False), 0o640,
              (0, grp.getgrnam("lastvn-mail-read").gr_gid))
    print(f"{nick} — {label}")


def uncertain_keys(samples):
    failed = [source for source, (_, err) in samples.items() if err]
    if not failed:
        return set()
    try:
        scopes = json.loads(ROUTES.with_name("sources.json").read_bytes())
        return {nick for source in failed for nick in (*scopes[source], *samples[source][0])}
    except (OSError, KeyError, ValueError):
        return None


def snapshot(samples, state, stamp, error=False, moving=()):
    live = set()
    failed = []
    for source, (names, unavailable) in samples.items():
        if unavailable:
            failed.append(f"{source} ({unavailable})")
        else:
            live.update(names)
    missing = {name: session.missing_at for name, session in state.seen.items() if session.missing_at}
    uncertain = None if error else uncertain_keys(samples)
    data = {"moving": sorted(moving), "uncertain": sorted(uncertain) if uncertain is not None else None, "stamp": stamp, "online": sorted(live) if not error else [],
            "missing": missing, "failed": ["опрос Xray"] if error else failed}
    write(SNAPSHOT, json.dumps(data), 0o600)


def show_status(keys):
    try:
        data = json.loads(SNAPSHOT.read_bytes())
    except FileNotFoundError:
        print("Нет данных от службы. Проверь: systemctl status lastvn-mail")
        return
    stamp = datetime.fromisoformat(data["stamp"])
    stale = not 0 <= (datetime.now(timezone.utc) - stamp).total_seconds() <= 15
    print("Последний опрос:", stamp.astimezone(MOSCOW).strftime("%H:%M:%S МСК"))
    if stale:
        print("Данные устарели. Проверь: systemctl status lastvn-mail")
    elif data["failed"]:
        print("Недоступные источники:", ", ".join(data["failed"]))
    labels = device_labels()
    for name in sorted(keys | set(data["online"]) | set(data["missing"]) | set(data.get("moving", []))):
        if stale:
            status = "нет свежих данных"
        elif name in data.get("moving", []):
            status = "онлайн — идёт передача данных"
        elif name in data["online"]:
            status = "онлайн"
        elif data["failed"] and (data.get("uncertain") is None or name in data["uncertain"]):
            status = "нет полных данных"
        elif name in data["missing"]:
            elapsed = max(0, int((stamp - datetime.fromisoformat(data["missing"][name])).total_seconds()))
            status = f"соединение исчезло, проверяем ({elapsed}/{CONFIRM_SECONDS} с)"
        else:
            status = "активных соединений нет"
        print(f"{name}  |  {labels.get(name, 'устройство не подписано')}  |  {status}")


def status(live):
    if not live:
        service = subprocess.run(["systemctl", "is-active", UNIT.name], capture_output=True, text=True)
        print("Служба уведомлений:", service.stdout.strip() or "неизвестно")
        if DB.is_file():
            with sqlite3.connect(f"file:{DB}?mode=ro", uri=True) as db:
                count, = db.execute("SELECT COUNT(*) FROM pending").fetchone()
            print("Писем в очереди:", count)
    signature = None
    try:
        while True:
            if live and sys.stdout.isatty():
                print("\033[2J\033[H", end="")
            current = tuple(path.stat().st_mtime_ns if path.is_file() else None
                            for path in (CONFIG, Path("/etc/lastvn-ws/config.json")))
            if signature != current:
                keys = registered_keys()
                signature = current
            show_status(keys)
            if not live:
                return
            print("Ctrl+C — выход", flush=True)
            time.sleep(POLL_SECONDS)
    except KeyboardInterrupt:
        return


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="action",required=True)
    installer = commands.add_parser("install")
    installer.add_argument("mail")
    installer.add_argument("--new-password", action="store_true")
    commands.add_parser("test")
    commands.add_parser("watch")
    commands.add_parser("refresh-routes")
    display = commands.add_parser("status")
    display.add_argument("--live", action="store_true")
    device = commands.add_parser("device")
    device.add_argument("nick")
    device.add_argument("label")
    args = parser.parse_args()
    if args.action == "install":
        install(args.mail, args.new_password)
    elif args.action == "refresh-routes":
        publish_routes()
    elif args.action == "status":
        status(args.live)
    elif args.action == "device":
        set_device(args.nick, args.label)
    elif args.action == "test":
        now = datetime.now(timezone.utc)
        example = report("Пример", now.isoformat(), (now-timedelta(minutes=12)).isoformat(),
                         (now-timedelta(minutes=2)).isoformat())
        send(read_cfg(), "LastVN — тестовое письмо", "Пример отчёта с вымышленными событиями.\n\n" + example, make_msgid())
        print("Яндекс SMTP принял тестовое письмо.")
    else:
        watch()


if __name__ == "__main__":
    try:
        main()
    except smtplib.SMTPAuthenticationError:
        sys.exit("Яндекс отклонил авторизацию. Проверь пароль приложения и доступ по SMTP.")
    except (OSError, ValueError, subprocess.SubprocessError, smtplib.SMTPException) as error:
        sys.exit(str(error))
