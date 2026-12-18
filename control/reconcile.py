"""One private HandlerService and a dedicated, pre-routed meter per credential."""

import asyncio
import json
import sqlite3
import tempfile
import time
from pathlib import Path

from auth import require
from nodes import accept, allowed, receipt, render
from oidc import digest
from ru_cache import LeaseCache


def alias(uid):
    return "lv-" + digest(uid)[:32]


class Handler:
    def __init__(self, binary, port, config, tags):
        self.binary = binary
        self.server = f"--server=127.0.0.1:{port}"
        self.config = config
        self.tags = tags
        require(tags and set(tags) == {i["tag"] for i in config["inbounds"]})
        require(config["outbounds"][0]["protocol"] == "blackhole")
        require(config["api"]["listen"] == f"127.0.0.1:{port}")
        render(config, tags, {})
        require(
            all(
                not i["settings"]["clients"]
                for i in config["inbounds"]
                if i["tag"] in tags
            )
        )

    def check_route(self, uid, meter):
        # No missing or shadowed account routes, no shared outbound ports.
        name = alias(uid)
        entries = self.config["routing"]["rules"]
        require(
            all(
                set(r) <= {"type", "inboundTag", "user", "outboundTag"}
                and len(r["user"]) == 1
                for r in entries
            )
        )
        matches = [r for r in entries if r["user"] == [name]]
        require(
            len(matches) == 1
            and matches[0]["outboundTag"] == name
            and set(matches[0]["inboundTag"]) == set(self.tags)
        )
        paths = [o for o in self.config["outbounds"] if o.get("tag") == name]
        require(len(paths) == 1 and paths[0]["protocol"] == "vless")
        settings = paths[0]["settings"]
        targets = settings.get("vnext", [settings])
        require(
            len(targets) == 1
            and targets[0]["address"] == "127.0.0.1"
            and targets[0]["port"] == meter.listener_port
        )

    async def call(self, op, *args):
        # Suppress CLI messages containing identifiers; read back actual state separately.
        proc = await asyncio.create_subprocess_exec(
            self.binary,
            "api",
            op,
            self.server,
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            out, _ = await asyncio.wait_for(proc.communicate(), 5)
        finally:
            if proc.returncode is None:
                proc.kill()
                await proc.wait()
        require(proc.returncode == 0)
        return out

    async def users(self, tag):
        data = json.loads(await self.call("inbounduser", "-tag=" + tag))
        rows = data.get("users", [])
        require(all(r["email"] == alias(r["account"]["id"]) for r in rows))
        result = {r["account"]["id"] for r in rows}
        require(len(result) == len(rows))
        return result

    async def reconcile(self, desired):
        for tag, options in self.tags.items():
            current = await self.users(tag)
            for uid in current - desired:
                await self.call("rmu", "-tag=" + tag, alias(uid))
            missing = desired - current
            if missing:
                cfg = render(self.config, {tag: options}, missing)
                items = [i for i in cfg["inbounds"] if i["tag"] == tag]
                with tempfile.TemporaryDirectory() as tmp:
                    f = Path(tmp) / "add.json"
                    f.write_text(json.dumps({"inbounds": items}))
                    await self.call("adu", str(f))
            require(await self.users(tag) == desired)


class Agent:
    def __init__(
        self, db, node, key, handler, meters, clock=time.time, *, backup_dir=None
    ):
        self.db, self.node, self.key, self.handler, self.meters, self.clock = (
            db,
            node,
            key,
            handler,
            meters,
            clock,
        )
        self.lock = asyncio.Lock()
        require(node in ("DE", "RU"))
        self.cache = LeaseCache(db, backup_dir, key) if node == "RU" else None
        self.policy = sqlite3.connect(":memory:") if self.cache else db
        self.policy.execute(
            "CREATE TABLE IF NOT EXISTS policy(node TEXT PRIMARY KEY, version INTEGER, body TEXT)"
        )
        db.execute(
            "CREATE TABLE IF NOT EXISTS watermark(node TEXT PRIMARY KEY, ts INTEGER)"
        )
        for meter in meters.values():
            require(meter.blocked)
        require(len(set(meters.values())) == len(meters))
        self.timers = {}
        require(len({m.listener_port for m in meters.values()}) == len(meters))
        for uid, meter in meters.items():
            handler.check_route(uid, meter)

    def block(self, uid):
        meter = self.meters[uid]
        timer = self.timers.pop(uid, None)
        if timer:
            timer.cancel()
        if not meter.blocked:
            meter.apply(
                {"quota": meter.quota, "mbps": meter.rate * 8 / 1e6, "blocked": True}
            )

    async def sync(self, packet=None):
        async with self.lock:
            now = int(self.clock())
            prev = self.db.execute(
                "SELECT ts FROM watermark WHERE node=?", (self.node,)
            ).fetchone()
            if prev and now < prev[0]:
                for uid in self.meters:
                    self.block(uid)
                raise RuntimeError("clock moved backwards")
            with self.db:
                self.db.execute(
                    "INSERT OR REPLACE INTO watermark VALUES(?,?)", (self.node, now)
                )
            if self.cache:
                if packet is not None:
                    self.cache.stage(packet, now)
                else:
                    try:
                        stored = self.cache.recover(now)
                        if stored is not None:
                            accept(self.policy, self.node, self.key, stored, now)
                        else:
                            with self.policy:
                                self.policy.execute("DELETE FROM policy")
                    except Exception:
                        for uid in self.meters:
                            self.block(uid)
                        raise
            if packet is not None:
                accept(self.policy, self.node, self.key, packet, now)
            target = set(allowed(self.policy, self.node, now))
            for uid in self.meters.keys() - target:
                self.block(uid)
            require(target <= self.meters.keys())
            for uid in target:
                require(self.meters[uid].name == alias(uid))
            await self.handler.reconcile(target)
            # A long CLI call must never extend the lease or re-enable expired entries.
            row = self.policy.execute(
                "SELECT body FROM policy WHERE node=?", (self.node,)
            ).fetchone()
            if row is None:
                return None
            _, end, rows = json.loads(row[0])
            loop = asyncio.get_running_loop()
            now_after = self.clock()
            require(now_after >= now)
            if self.cache and packet is not None:
                require(
                    now_after < end
                    and target == set(allowed(self.policy, self.node, now_after))
                )
                self.cache.publish(packet)
                now_after = self.clock()
                require(now_after >= now)
            for uid, _, until in rows:
                if uid not in target:
                    continue
                if until <= now_after:
                    self.block(uid)
                    continue
                meter = self.meters[uid]
                if meter.blocked:
                    meter.apply(
                        {
                            "quota": meter.quota,
                            "mbps": meter.rate * 8 / 1e6,
                            "blocked": False,
                        }
                    )
                timer = self.timers.pop(uid, None)
                if timer:
                    timer.cancel()
                self.timers[uid] = loop.call_later(until - now_after, self.block, uid)
            if packet is not None:
                require(
                    now_after < end
                    and target == set(allowed(self.policy, self.node, now_after))
                )
                return receipt(self.key, self.node, packet)
            return None
