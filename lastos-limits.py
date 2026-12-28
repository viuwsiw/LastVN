#!/usr/bin/env python3
"""Per-nickname download limits for LastOS's VLESS Direct service."""

import asyncio
import fcntl
import json
import os
from pathlib import Path
import re
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import uuid

CONFIG = Path("/usr/local/etc/xray/config.json")
XRAY = "/usr/local/bin/xray"
SETTINGS = Path("/etc/lastos-limits.json")
GATEWAY = Path("/etc/lastos-limits-egress.json")
UNIT = Path("/etc/systemd/system/lastos-limits.service")
DB = Path("/var/lib/lastos-limits/usage.db")
SERVICE = "lastos-limits.service"
LIVE = Path("/etc/lastos-limits-live")
CONTROL = Path("/run/lastos-limits/control.sock")
PREFIX = "lastos-limit-"
GATEWAY_PORT = 16099
PORT_BASE = 16100
NICK = re.compile(r"[A-Za-z0-9_.-]{1,64}")
UPLOAD_SCHEMA = "CREATE TABLE IF NOT EXISTS usage_upload (nick TEXT PRIMARY KEY, bytes INTEGER NOT NULL)"


def run(*args):
    subprocess.run(args, check=True)


def world():
    return json.loads(SETTINGS.read_text()) if SETTINGS.exists() else {}


def open_db(path, *, uri=False):
    db = sqlite3.connect(path, uri=uri)
    db.execute("PRAGMA trusted_schema=OFF")
    return db


def validate_nick(name):
    if not NICK.fullmatch(name):
        raise ValueError("Некорректный ник")


def saved_bytes(name):
    if not DB.exists():
        return 0
    with open_db(f"file:{DB}?mode=ro", uri=True) as db:
        row = db.execute("SELECT bytes FROM usage WHERE nick = ?", (name,)).fetchone()
        upload = db.execute("SELECT bytes FROM usage_upload WHERE nick = ?", (name,)).fetchone() if db.execute("SELECT 1 FROM sqlite_schema WHERE name='usage_upload'").fetchone() else None
        return (row[0] if row else 0) + (upload[0] if upload else 0)


def write(path, content, mode=0o600):
    fd, temp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
            os.fchmod(handle.fileno(), mode)
        os.replace(temp, path)
    finally:
        Path(temp).unlink(missing_ok=True)


def as_json(data):
    return (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode()


def checked_config(data):
    with tempfile.NamedTemporaryFile(suffix=".json") as draft:
        draft.write(data)
        draft.flush()
        run(XRAY, "run", "-test", "-c", draft.name)


def install():
    write(UNIT, b"""[Unit]
Description=LastOS VLESS download limits
After=network.target
Before=xray.service

[Service]
DynamicUser=true
StateDirectory=lastos-limits
RuntimeDirectory=lastos-limits
RuntimeDirectoryMode=0700
LoadCredential=settings.json:/etc/lastos-limits.json
LoadCredential=egress.json:/etc/lastos-limits-egress.json
Environment=XRAY_LOCATION_ASSET=/usr/local/share/xray
ExecStart=/usr/local/sbin/lastos-limits serve
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
""", 0o644)
    run("systemctl", "daemon-reload")


def compile_configs(config, limits, local_id=None):
    current_inbound = config["inbounds"][0]
    profile_inbounds = [item["tag"] for item in config["inbounds"] if item.get("tag") in {
        current_inbound["tag"], "lastvn-tcp", "lastvn-tls-ws", "lastvn-tls-grpc", "lastvn-hysteria",
    }]
    # Older DE installs may retain their original loopback tags after a repair.
    # Include only the same managed clients on the known nginx backends.
    for node in config["inbounds"]:
        stream = node.get("streamSettings", {})
        tag = node.get("tag")
        if (tag and tag not in profile_inbounds and node.get("protocol") == "vless"
                and node.get("listen") == "127.0.0.1" and stream.get("security", "none") == "none"
                and (str(node.get("port")), stream.get("network")) in (("16201", "ws"), ("16202", "grpc"))
                and node.get("settings") == current_inbound["settings"]):
            profile_inbounds.append(tag)
    old_routing = config.setdefault("routing", {}).setdefault("rules", [])
    old_routing[:] = [
        rule for rule in old_routing if not rule.get("outboundTag", "").startswith(PREFIX)
    ]
    outbounds = config["outbounds"]
    outbounds[:] = [item for item in outbounds if not item.get("tag", "").startswith(PREFIX)]
    local_id = local_id or str(uuid.uuid4())
    add_rules = []
    for name, item in limits.items():
        tag = PREFIX + name
        outbounds.append({
            "tag": tag, "protocol": "vless",
            "settings": {
                "address": "127.0.0.1", "port": item["port"],
                "id": local_id, "encryption": "none",
            },
        })
        add_rules.append({
            "type": "field", "user": [name], "inboundTag": profile_inbounds,
            "outboundTag": tag,
        })
    old_routing[:0] = add_rules
    block_rules = [rule for rule in old_routing if rule.get("outboundTag") == "block"
                   and not any(key in rule for key in ("inboundTag", "user"))]
    gateway = {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "127.0.0.1", "port": GATEWAY_PORT, "protocol": "vless",
            "tag": "lastos-limits-egress",
            "settings": {"clients": [{"id": local_id}], "decryption": "none"},
            "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": True},
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom"},
                      {"tag": "block", "protocol": "blackhole"}],
        "routing": {"domainStrategy": "IPOnDemand", "rules": block_rules},
    }
    return as_json(config), as_json(gateway), as_json(limits)


def active():
    return subprocess.run(("systemctl", "is-active", "--quiet", SERVICE)).returncode == 0


def local_ports():
    with open("/proc/net/tcp", encoding="ascii") as table:
        return {int(fields[1].split(":")[1], 16) for row in table.readlines()[1:]
                if (fields := row.split())[3] == "0A"}


def reserved_ports(limits):
    return {GATEWAY_PORT, *(item["port"] for item in limits.values())} if limits else set()


def ready_settings(expected):
    run("systemctl", "is-active", "--quiet", SERVICE)
    if not CONTROL.exists() or not reserved_ports(expected) <= local_ports():
        raise ValueError("Локальный ограничитель не открыл все слушатели")


def next_port(limits):
    used = {item["port"] for item in limits.values()} | local_ports()
    port = next((port for port in range(PORT_BASE, PORT_BASE + 1000) if port not in used), None)
    if port is None:
        raise ValueError("Нет свободных внутренних портов для нового пользователя")
    return port


def prepare():
    config = json.loads(CONFIG.read_text())
    limits = world()
    clients = config["inbounds"][0]["settings"]["clients"]
    enrolled = {client["email"] for client in clients if client.get("email")}
    if len(enrolled) != len(clients):
        raise ValueError("Для учёта нужны уникальные ники у всех пользователей")
    for name in enrolled:
        validate_nick(name)
        if name not in limits:
            limits[name] = {"quota": 0, "mbps": 0, "port": next_port(limits)}
        limits[name]["blocked"] = False
    for name in set(limits) - enrolled:
        limits[name]["blocked"] = True
    if not limits:
        raise ValueError("Сначала создай пользователя VLESS Direct")
    routes = {rule.get("outboundTag") for rule in config.get("routing", {}).get("rules", [])}
    if LIVE.exists() and CONTROL.exists() and active() and all(
        PREFIX + name in routes for name in enrolled
    ):
        save_live(limits)
        print("Режим реального времени уже включён.")
        return
    deploy_runtime(config, limits)
    write(LIVE, b"1\n")
    print("Режим реального времени включён.")


def deploy_runtime(config, limits):
    if not UNIT.exists():
        raise ValueError("Сначала установи компонент лимитов: lastos-limits install")

    was_active = active()
    existing_ports = reserved_ports(world()) if was_active else set()
    main, gateway, applied = compile_configs(config, limits)
    checked_config(main)
    checked_config(gateway)
    before = {path: (path.read_bytes(), path.stat().st_mode & 0o777) if path.exists() else None
              for path in (CONFIG, SETTINGS, GATEWAY)}
    if (reserved_ports(json.loads(applied)) - existing_ports) & local_ports():
        raise ValueError("Один из внутренних портов ограничителя уже занят")
    restarted_xray = False
    try:
        write(SETTINGS, applied)
        write(GATEWAY, gateway)
        if limits:
            run("systemctl", "enable", SERVICE)
            run("systemctl", "restart", SERVICE)
            for _ in range(30):
                try:
                    ready_settings(json.loads(applied))
                    break
                except (subprocess.CalledProcessError, ValueError):
                    time.sleep(0.1)
            else:
                raise ValueError("Локальный ограничитель не готов")
        write(CONFIG, main, before[CONFIG][1])
        restarted_xray = True
        run("systemctl", "restart", "xray")
        run("systemctl", "is-active", "--quiet", "xray")
        if not limits and was_active:
            run("systemctl", "disable", "--now", SERVICE)
    except BaseException:
        for path, old in before.items():
            if old is None:
                path.unlink(missing_ok=True)
            else:
                write(path, *old)
        subprocess.run(("systemctl", "restart", SERVICE) if was_active
                       else ("systemctl", "disable", "--now", SERVICE), check=False)
        if restarted_xray:
            subprocess.run(("systemctl", "restart", "xray"), check=False)
        raise



def push_settings(limits):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as pipe:
        pipe.settimeout(12)
        pipe.connect(str(CONTROL))
        pipe.sendall(as_json(limits) + b"\x00")
        pipe.shutdown(socket.SHUT_WR)
        with pipe.makefile("rb") as response:
            status = response.readline().decode(errors="replace").strip()
        if status != "OK":
            raise ValueError(status or "Нет ответа от ограничителя")


def save_live(limits):
    if not LIVE.exists():
        raise ValueError("Сначала включи режим реального времени: lastos-limits prepare")
    undo = SETTINGS.read_bytes()
    write(SETTINGS, as_json(limits))
    try:
        push_settings(limits)
    except BaseException:
        write(SETTINGS, undo)
        try:
            push_settings(json.loads(undo))
        except (OSError, ValueError):
            pass
        raise


def set_limit(name, quota, mbps):
    validate_nick(name)
    quota, mbps = int(quota), int(mbps)
    if not 0 <= quota <= 1_000_000 or not 0 <= mbps <= 10000:
        raise ValueError("Лимиты: 0–1000000 ГиБ и 0–10000 Мбит/с. Ноль означает безлимит.")
    limits = world()
    if name not in limits or limits[name].get("blocked"):
        raise ValueError("Ник не активирован в режиме реального времени")
    limits[name].update(quota=quota * 1024**3, mbps=mbps)
    save_live(limits)
    report(name)


def unlimit_speed():
    limits = world()
    changed = [item for item in limits.values() if item.get("mbps", 0)]
    if changed:
        for item in changed:
            item["mbps"] = 0
        save_live(limits)
    print(f"Снято ограничений скорости: {len(changed)}")


def block_user(name, blocked):
    limits = world()
    if name not in limits:
        raise ValueError("Ник не активирован в режиме реального времени")
    limits[name]["blocked"] = blocked
    save_live(limits)


def enroll(name):
    if not LIVE.exists():
        return
    limits = world()
    if name not in limits:
        limits[name] = {"quota": 0, "mbps": 0, "port": next_port(limits), "blocked": True}
    gateway = json.loads(GATEWAY.read_text())
    key = gateway["inbounds"][0]["settings"]["clients"][0]["id"]
    config = json.loads(CONFIG.read_text())
    main, _, _ = compile_configs(config, limits, key)
    checked_config(main)
    previous = CONFIG.read_bytes()
    mode = CONFIG.stat().st_mode & 0o777
    write(CONFIG, main, mode)
    try:
        save_live(limits)
    except BaseException:
        write(CONFIG, previous, mode)
        raise

def report(name):
    limit = world().get(name, {})
    quota = limit.get("quota", 0)
    rate = limit.get("mbps", 0)
    print(f"Ник: {name}")
    print(f"Общая квота: {quota // 1024**3} ГиБ" if quota else "Квота: безлимит")
    print(f"Скорость в каждом направлении: {rate} Мбит/с" if rate else "Скорость: безлимит")
    print(f"Учтено всего: {saved_bytes(name) / 1024**3:.3f} ГиБ")


def forget_deleted(name):
    validate_nick(name)
    config = json.loads(CONFIG.read_text())
    if any(client.get("email") == name for inbound in config["inbounds"]
           for client in inbound.get("settings", {}).get("clients", [])):
        raise ValueError("Сначала удали пользователя из Xray")
    limits = world()
    if name in limits and LIVE.exists():
        # The live Xray may still refer to this port. Never reuse it before a restart.
        limits[name].update(quota=0, mbps=0, blocked=True, reset_usage=True)
        save_live(limits)
        limits[name].pop("reset_usage")
        write(SETTINGS, as_json(limits))
    else:
        if name in limits:
            del limits[name]
            write(SETTINGS, as_json(limits))
            if active():
                if limits:
                    run("systemctl", "restart", SERVICE)
                else:
                    run("systemctl", "disable", "--now", SERVICE)
    if DB.exists() and (not LIVE.exists() or name not in limits):
        with open_db(DB) as db:
            db.execute(UPLOAD_SCHEMA)
            db.execute("DELETE FROM usage WHERE nick = ?", (name,))
            db.execute("DELETE FROM usage_upload WHERE nick = ?", (name,))


def flush_usage(db, meters):
    pending = [meter for meter in meters
               if (meter.used, meter.uploaded) != (meter.saved, meter.saved_uploaded)]
    if not pending:
        return
    with db:
        db.executemany(
            "INSERT INTO usage (nick, bytes) VALUES (?, ?) ON CONFLICT(nick) DO UPDATE SET bytes=excluded.bytes",
            [(meter.name, meter.used) for meter in pending],
        )
        db.executemany(
            "INSERT INTO usage_upload (nick, bytes) VALUES (?, ?) ON CONFLICT(nick) DO UPDATE SET bytes=excluded.bytes",
            [(meter.name, meter.uploaded) for meter in pending],
        )
    for meter in pending:
        meter.saved, meter.saved_uploaded = meter.used, meter.uploaded


class UsageWriter:
    def __init__(self, path, lock):
        self.path, self.lock = path, lock

    def commit(self, frozen):
        from contextlib import closing
        with closing(open_db(self.path)) as db:
            db.execute("PRAGMA busy_timeout=250")
            db.execute("PRAGMA synchronous=NORMAL")
            flush_usage(db, frozen)

    async def save(self, meters):
        from types import SimpleNamespace
        async with self.lock:
            pending = [(m, SimpleNamespace(name=m.name, used=m.used, uploaded=m.uploaded,
                                           saved=m.saved, saved_uploaded=m.saved_uploaded))
                       for m in meters if (m.used,m.uploaded)!=(m.saved,m.saved_uploaded)]
            if not pending:
                return
            work = asyncio.create_task(asyncio.to_thread(self.commit, [r for _,r in pending]))
            try:
                await asyncio.shield(work)
            except asyncio.CancelledError:
                # A worker thread cannot be interrupted. Join before a reset or final flush.
                await work
                raise
            except sqlite3.OperationalError as exc:
                if getattr(exc,'sqlite_errorcode',0) & 255 not in (sqlite3.SQLITE_BUSY,sqlite3.SQLITE_LOCKED):
                    raise
                print("USAGE_BUSY retry next snapshot", flush=True)
                return
            for meter, snapshot in pending:
                meter.saved, meter.saved_uploaded = snapshot.used, snapshot.uploaded


class RelayReader(asyncio.StreamReader):
    """Deliver a free, ordered read directly when the consumer is waiting.

    All operations run on the meter's event loop. A write that would queue,
    exhaust a quota or need a timer goes through the ordinary stream path.
    """
    ready = False
    peer = None

    async def read(self, n=-1):
        self.ready = True
        try:
            return await super().read(n)
        finally:
            self.ready = False

    def feed_data(self, data):
        if self.ready and self.peer and self.exception() is None:
            meter, writer, progress, owner = self.peer
            if (not meter.blocked and not owner.cancelling() and not writer.is_closing()
                    and writer.transport.get_write_buffer_size() == 0
                    and meter.immediate(len(data), progress is not None)):
                try:
                    writer.write(data)
                except Exception as exc:
                    self.ready = False
                    self.set_exception(exc)
                    return
                if progress is None:
                    meter.used += len(data)
                else:
                    meter.uploaded += len(data)
                    progress[0] += len(data)
                return
        # Until the consumer finishes this read, later bytes must not
        # overtake the chunk in the StreamReader buffer.
        self.ready = False
        super().feed_data(data)


async def listen_meter(meter, port):
    loop = asyncio.get_running_loop()
    def factory():
        return asyncio.StreamReaderProtocol(RelayReader(), meter.connection)
    return await loop.create_server(factory, "127.0.0.1", port)


async def open_gateway():
    loop = asyncio.get_running_loop()
    reader = RelayReader()
    protocol = asyncio.StreamReaderProtocol(reader)
    transport, _ = await loop.create_connection(lambda: protocol, "127.0.0.1", GATEWAY_PORT)
    return reader, asyncio.StreamWriter(transport, protocol, reader, loop)


class Meter:
    def __init__(self, name, settings, db):
        self.name = name
        self.connections = set()
        self.policy_changed = asyncio.Event()
        self.db = db
        row = db.execute("SELECT bytes FROM usage WHERE nick = ?", (name,)).fetchone()
        self.used = row[0] if row else 0
        row = db.execute("SELECT bytes FROM usage_upload WHERE nick = ?", (name,)).fetchone()
        self.uploaded = row[0] if row else 0
        self.saved, self.saved_uploaded = self.used, self.uploaded
        self.locks = (asyncio.Lock(), asyncio.Lock())
        self.background = None
        self.apply(settings)

    def apply(self, settings):
        self.quota = settings["quota"]
        self.rate = settings["mbps"] * 1_000_000 / 8
        self.blocked = settings.get("blocked", False)
        self.next_send = [0.0, 0.0]
        self.policy_changed.set()
        self.policy_changed = asyncio.Event()
        if settings.get("reset_usage"):
            with self.db:
                self.db.execute("DELETE FROM usage WHERE nick = ?", (self.name,))
                self.db.execute("DELETE FROM usage_upload WHERE nick = ?", (self.name,))
            self.used = self.saved = self.uploaded = self.saved_uploaded = 0
        if self.blocked or self.exhausted():
            self.cutoff()

    def exhausted(self):
        return bool(self.quota and self.used + self.uploaded >= self.quota)

    def immediate(self, size, up):
        # Called synchronously just before write and debit on the same loop.
        # The last quota byte must go through cutoff and durable accounting.
        if self.quota and self.used + self.uploaded + size >= self.quota:
            return False
        if not self.rate:
            return True
        # Multiple 256 KiB reads may arrive on the same event-loop turn.
        # At gigabit rates retain up to 8 ms of elapsed time (at most
        # 2 MiB of credit), with a 2 ms initial allowance as before.
        # Every connection debits the same per-account directional deadline.
        # The synchronous path never yields between checking and consuming
        # credit, and cannot race a paced writer holding the direction lock.
        if self.locks[up].locked():
            return False
        now = asyncio.get_running_loop().time()
        credit = min(.002,2097152/self.rate)
        if self.next_send[up] and len(self.connections)>1 and self.rate >= 125000000:
            credit = min(.008,2097152/self.rate)
        deadline = max(self.next_send[up],now-credit) + size/self.rate
        if deadline > now:
            return False
        self.next_send[up] = deadline
        return True

    def cutoff(self, owner=None):
        for task in self.connections:
            if task is not owner:
                task.cancel()

    async def download(self, reader, writer, owner=None):
        async def read():
            return await reader.read(131072)
        return await self.forward(read, writer, None, owner)

    async def upload(self, reader, writer, progress, owner=None):
        async def read():
            return await reader.read(131072)
        clean = await self.forward(read, writer, progress, owner)
        if clean:
            writer.write_eof()
        return clean

    async def forward(self, read, writer, progress, owner):
        up = progress is not None
        clock = asyncio.get_running_loop().time
        pending = memoryview(b"")
        yielded = 0
        while not self.blocked and not self.exhausted():
            if not pending:
                data = await read()
                if not data:
                    return True
                # A policy change can arrive while awaiting the read. With no
                # pacing or quota the write and debit cannot interleave.
                if self.blocked:
                    return False
                if not self.rate and not self.quota:
                    writer.write(data)
                    n = len(data)
                    if up:
                        self.uploaded += n
                        progress[0] += n
                    else:
                        self.used += n
                    del data
                    await writer.drain()
                    yielded += n
                    if yielded >= 262144:
                        yielded = 0
                        await asyncio.sleep(0)
                    continue
                pending = memoryview(data)
                del data
            async with self.locks[up]:
                while True:
                    if self.blocked or self.exhausted():
                        return False
                    size = max(256, int(self.rate * .002)) if self.rate else len(pending)
                    if self.quota:
                        size = min(size, self.quota - self.used - self.uploaded)
                    chunk = pending[:size]
                    if not self.rate:
                        break
                    now = clock()
                    start = self.next_send[up]
                    start = max(start, now - .002) if start else now
                    deadline = start + len(chunk) / self.rate
                    if deadline > now:
                        changed = self.policy_changed
                        try:
                            await asyncio.wait_for(changed.wait(), deadline - now)
                            continue
                        except asyncio.TimeoutError:
                            if changed.is_set():
                                continue
                    self.next_send[up] = deadline
                    break
                # Both directions share a single event loop. Recheck after pacing
                # and debit the shared quota without yielding to another stream.
                if self.quota:
                    chunk = chunk[:max(0, self.quota - self.used - self.uploaded)]
                if not chunk:
                    return False
                n = len(chunk)
                writer.write(chunk)
                if up:
                    self.uploaded += n
                    progress[0] += n
                else:
                    self.used += n
                pending = pending[n:]
                if self.exhausted():
                    self.cutoff(owner)
                    if self.background is None:
                        flush_usage(self.db, (self,))
                    else:
                        await self.background.save((self,))
                    return False
            await writer.drain()
            yielded += n
            if yielded >= 262144:
                yielded = 0
                await asyncio.sleep(0)
        return False

    async def connection(self, reader, writer):
        remote_writer = None
        tasks = []
        task = asyncio.current_task()
        self.connections.add(task)
        try:
            if self.blocked or self.exhausted():
                return
            progress = [0]
            if isinstance(reader, RelayReader):
                remote_reader, remote_writer = await open_gateway()
                remote_reader.peer = (self, writer, None, task)
                reader.peer = (self, remote_writer, progress, task)
            else:
                remote_reader, remote_writer = await asyncio.open_connection("127.0.0.1", GATEWAY_PORT)
            tasks = [
                asyncio.create_task(self.download(remote_reader, writer, task)),
                asyncio.create_task(self.upload(reader, remote_writer, progress, task)),
            ]
            # A client may finish sending before the remote finishes replying.
            done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for pipe in done:
                pipe.result()
            if self.exhausted() or self.blocked:
                return
            if tasks[0] not in done:
                await tasks[0]
            elif tasks[0].result() is True and tasks[1] not in done:
                # Downstream FIN is not a request to discard upstream data.
                writer.write_eof()
                previous = progress[0]
                while not self.blocked and not self.exhausted():
                    finished, _ = await asyncio.wait([tasks[1]], timeout=120)
                    if finished:
                        tasks[1].result()
                        break
                    if progress[0] == previous:
                        break
                    previous = progress[0]
        except (ConnectionError, OSError):
            pass
        finally:
            self.connections.discard(task)
            if isinstance(reader, RelayReader):
                reader.peer = None
                if remote_writer is not None:
                    remote_reader.peer = None
            for pipe in tasks:
                pipe.cancel()
            for stream in (remote_writer, writer):
                if stream:
                    stream.close()
            await asyncio.gather(*tasks, return_exceptions=True)


async def serve():
    folder = Path(os.environ["CREDENTIALS_DIRECTORY"])
    limits = json.loads((folder / "settings.json").read_text())
    db_path = Path(os.environ["STATE_DIRECTORY"]) / "usage.db"
    control_path = Path(os.environ["RUNTIME_DIRECTORY"]) / "control.sock"
    with open_db(db_path) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=NORMAL")
        db.execute("CREATE TABLE IF NOT EXISTS usage (nick TEXT PRIMARY KEY, bytes INTEGER NOT NULL)")
        db.execute(UPLOAD_SCHEMA)
        gateway = await asyncio.create_subprocess_exec(XRAY, "run", "-c", str(folder / "egress.json"))
        listeners = {}

        async def reconcile(updated):
            new = {}
            try:
                for name, settings in updated.items():
                    validate_nick(name)
                    if name in listeners:
                        if settings["port"] != listeners[name][2]:
                            raise ValueError("Нельзя изменить активный внутренний порт")
                        continue
                    meter = Meter(name, settings, db)
                    meter.background = background
                    listener = await listen_meter(meter, settings["port"])
                    new[name] = (listener, meter, settings["port"])
            except BaseException:
                for listener, _, _ in new.values():
                    listener.close()
                    await listener.wait_closed()
                raise
            listeners.update(new)
            for name, (_, meter, _) in listeners.items():
                meter.apply(updated.get(name, {"quota": 0, "mbps": 0, "blocked": True}))

        async def control(reader, writer):
            try:
                raw = await asyncio.wait_for(reader.readuntil(b"\x00"), 10)
                async with lock:
                    await reconcile(json.loads(raw[:-1]))
                writer.write(b"OK\n")
            except (OSError, ValueError, KeyError, asyncio.LimitOverrunError,
                    asyncio.IncompleteReadError, TimeoutError) as error:
                writer.write((str(error) + "\n").encode())
            finally:
                try:
                    await writer.drain()
                finally:
                    writer.close()

        lock = asyncio.Lock()
        background = UsageWriter(db_path, lock)
        server = None
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        loop.add_signal_handler(signal.SIGTERM, stop.set)
        watchers = []

        async def persist():
            while True:
                await asyncio.sleep(1)
                await background.save(meter for _, meter, _ in listeners.values())

        try:
            await reconcile(limits)
            control_path.unlink(missing_ok=True)
            server = await asyncio.start_unix_server(control, str(control_path), limit=200000)
            gateway_exit = asyncio.create_task(gateway.wait())
            traffic = asyncio.create_task(persist())
            stopping = asyncio.create_task(stop.wait())
            watchers = [gateway_exit, traffic, stopping]
            done, _ = await asyncio.wait(watchers, return_when=asyncio.FIRST_COMPLETED)
            if stopping not in done:
                if traffic in done:
                    traffic.result()
                raise RuntimeError(f"Внутренний Xray завершился с кодом {gateway_exit.result()}")
        finally:
            for task in watchers:
                task.cancel()
            if server:
                server.close()
            for listener, _, _ in listeners.values():
                listener.close()
            connections = {task for _, meter, _ in listeners.values() for task in meter.connections}
            for task in connections:
                task.cancel()
            if gateway.returncode is None:
                gateway.terminate()
                await gateway.wait()
            await asyncio.gather(*watchers, *connections, return_exceptions=True)
            if server:
                await server.wait_closed()
            for listener, _, _ in listeners.values():
                await listener.wait_closed()
            flush_usage(db, (meter for _, meter, _ in listeners.values()))
            loop.remove_signal_handler(signal.SIGTERM)


def main():
    arguments = sys.argv[1:]
    if arguments == ["serve"]:
        asyncio.run(serve())
    elif os.geteuid():
        sys.exit("Запусти lastos-limits от root")
    elif arguments == ["install"]:
        install()
    elif arguments in (["prepare"], ["unlimit-speed"]):
        with open("/run/lock/lastos-admin.lock", "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if arguments == ["prepare"]:
                prepare()
            else:
                unlimit_speed()
    elif len(arguments) == 2 and arguments[0] == "show":
        validate_nick(arguments[1])
        report(arguments[1])
    elif len(arguments) == 2 and arguments[0] in ("block", "unblock", "enroll"):
        validate_nick(arguments[1])
        if arguments[0] == "enroll":
            enroll(arguments[1])
        else:
            block_user(arguments[1], arguments[0] == "block")
    elif len(arguments) == 2 and arguments[0] == "forget-deleted":
        forget_deleted(arguments[1])
    elif len(arguments) == 4 and arguments[0] == "set":
        with open("/run/lock/lastos-admin.lock", "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            set_limit(*arguments[1:])
    else:
        sys.exit("Использование: lastos-limits show НИК | set НИК ГиБ Мбит/с | unlimit-speed")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, sqlite3.Error, subprocess.CalledProcessError) as error:
        sys.exit(f"Ошибка лимитов LastOS: {error}")
