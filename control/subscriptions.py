"""Mutations run on the central writer. No network calls inside transactions."""

import secrets
from datetime import UTC, datetime
from uuid import uuid4

from auth import DAY, require
from oidc import digest

CHANGES = {
    "pause": ("ACTIVE", "PAUSED", "Действие вашей подписки временно приостановлено."),
    "resume": ("PAUSED", "ACTIVE", "Действие вашей подписки возобновлено."),
    "block": ("ACTIVE", "BLOCKED", "Доступ к сервису ограничен."),
    "unblock": ("BLOCKED", "ACTIVE", "Доступ к сервису восстановлен."),
    "block_paused": ("PAUSED", "BLOCKED_PAUSED", "Доступ к сервису ограничен."),
    "unblock_paused": ("BLOCKED_PAUSED", "PAUSED", "Доступ к сервису восстановлен."),
}
TITLES = {
    "pause": "Приостановить",
    "resume": "Возобновить",
    "block": "Заблокировать",
    "unblock": "Разблокировать",
    "extend": "Продлить",
    "block_paused": "Заблокировать",
    "unblock_paused": "Разблокировать",
}


def view(a, uid):
    s = a.row("SELECT status,expires FROM subscriptions WHERE uid=?", uid)
    if not s:
        return None
    return dict(
        s,
        expired=s["expires"] <= a.now(),
        devices=[
            dict(r, stats=metrics(a, r["id"]))
            for r in a.db.execute(
                "SELECT id,label FROM devices WHERE uid=? ORDER BY slot", (uid,)
            )
        ],
        slots=3,
        mbps=2000,
    )


def admin(a, actor):
    require(a.row("SELECT 1 FROM users WHERE id=? AND role='ADMIN'", actor))


def overview(a, actor):
    admin(a, actor)
    return [
        dict(r, subscription=view(a, r["id"]))
        for r in a.db.execute("SELECT id,login FROM users ORDER BY login")
    ]


def change(a, actor, form, *, sid=None, grant=None):
    with a.db:
        a.db.execute("BEGIN IMMEDIATE")
        admin(a, actor)
        now = a.now()
        if grant:
            form = a.row(
                """SELECT g.* FROM sub_grants g JOIN sessions s ON s.sid=g.sid
    WHERE g.id=? AND g.actor=? AND s.uid=g.actor AND s.expires>? AND g.until_ts>?""",
                grant,
                actor,
                now,
                now,
            )
            require(form)
        uid, verb, days = form["uid"], form["verb"], form["days"]
        s = a.row("SELECT * FROM subscriptions WHERE uid=?", uid)
        require(s and type(days) is int and 1 <= days <= 3650)
        status, end = s["status"], s["expires"]
        if grant:
            require((status, end) == (form["state"], form["expires"]))
        if verb == "extend":
            end = max(now, end) + days * DAY
            msg = "Срок действия подписки продлён до " + datetime.fromtimestamp(
                end, UTC
            ).strftime("%d.%m.%Y %H:%M UTC")
        else:
            require(verb in CHANGES and CHANGES[verb][0] == status)
            _, status, msg = CHANGES[verb]
            require(status != "ACTIVE" or end > now)
        if sid:
            ref = secrets.token_urlsafe(16)
            a.db.execute(
                "INSERT INTO sub_grants VALUES(?,?,?,?,?,?,?,?,?)",
                (
                    ref,
                    sid,
                    actor,
                    uid,
                    verb,
                    days,
                    s["expires"],
                    s["status"],
                    now + 120,
                ),
            )
            return ref
        a.db.execute("DELETE FROM sub_grants WHERE uid=?", (uid,))
        a.db.execute(
            "UPDATE subscriptions SET status=?,expires=? WHERE uid=?",
            (status, end, uid),
        )
        if status != "ACTIVE":
            a.db.execute("DELETE FROM enrollment_tokens WHERE uid=?", (uid,))
        a.db.execute(
            "INSERT INTO admin_audit VALUES(?,?,?,?)",
            (now, actor, verb + (" " + str(days) if verb == "extend" else ""), uid),
        )
        a.notify(uid, msg)
    return view(a, uid)


def device(a, uid, f, actor=None):
    with a.db:
        a.db.execute("BEGIN IMMEDIATE")
        if actor:
            admin(a, actor)
        s = view(a, uid)
        op = f["verb"]
        require(s and op in ("enroll", "claim", "remove", "reset", "rotate"))
        if op in ("enroll", "claim", "rotate"):
            require(s["status"] == "ACTIVE" and not s["expired"])
        token = secrets.token_urlsafe(32)
        if op == "enroll":
            require(not actor and len(s["devices"]) < 3)
            a.db.execute("DELETE FROM enrollment_tokens WHERE uid=?", (uid,))
            a.db.execute(
                "INSERT INTO enrollment_tokens VALUES(?,?,?)",
                (digest(token), uid, a.now() + 300),
            )
            return {"link": "https://lastvn.ru/#enroll=" + token}
        if op == "claim":
            require(
                not actor
                and a.db.execute(
                    "DELETE FROM enrollment_tokens WHERE token=? AND uid=? AND expires>?",
                    (digest(f["token"]), uid, a.now()),
                ).rowcount
            )
            label = f["label"].strip()
            require(0 < len(label) <= 48 and label.isprintable())
            slots = {1, 2, 3} - {
                r[0]
                for r in a.db.execute("SELECT slot FROM devices WHERE uid=?", (uid,))
            }
            require(slots)
            ref = str(uuid4())
            a.db.execute(
                "INSERT INTO devices VALUES(?,?,?,?)", (ref, uid, label, min(slots))
            )
        elif op == "reset":
            ref = uid
            a.db.execute("DELETE FROM devices WHERE uid=?", (uid,))
        else:
            ref = f["id"]
            require(a.row("SELECT 1 FROM devices WHERE uid=? AND id=?", uid, ref))
            if op == "remove":
                a.db.execute("DELETE FROM devices WHERE id=?", (ref,))
        a.db.execute("DELETE FROM enrollment_tokens WHERE uid=?", (uid,))
        if actor:
            a.db.execute(
                "INSERT INTO admin_audit VALUES(?,?,?,?)", (a.now(), actor, op, ref)
            )
        if op in ("claim", "rotate"):
            a.db.execute(
                """INSERT INTO device_credentials VALUES(?,?,?) ON CONFLICT(device)
   DO UPDATE SET uuid=excluded.uuid,token=excluded.token""",
                (ref, str(uuid4()), digest(token)),
            )
            a.notify(
                uid,
                "Устройство успешно зарегистрировано."
                if op == "claim"
                else "Конфигурация успешно обновлена.",
            )
            return {"link": "https://lastvn.ru/sub/" + token}
        a.notify(
            uid,
            "Устройство успешно отвязано от подписки."
            if op == "remove"
            else "Все устройства отвязаны.",
        )
        return {}


def credential(a, token):
    r = a.row(
        """SELECT uuid FROM device_credentials c JOIN devices d ON d.id=c.device
 JOIN subscriptions s ON s.uid=d.uid WHERE c.token=? AND s.status='ACTIVE' AND s.expires>?""",
        digest(token),
        a.now(),
    )
    require(r)
    return r[0]


def tick(a):
    now = a.now()
    with a.db:
        a.db.execute("BEGIN IMMEDIATE")
        a.db.execute("DELETE FROM enrollment_tokens WHERE expires<=?", (now,))
        a.db.execute("DELETE FROM sub_grants WHERE until_ts<=?", (now,))
        for uid, end in a.db.execute(
            "SELECT uid,expires FROM subscriptions WHERE expires<=?", (now + 7 * DAY,)
        ):
            days = next(i for i in (0, 1, 3, 7) if end - now <= i * DAY)
            if a.db.execute(
                "INSERT OR IGNORE INTO reminders VALUES(?,?,?)", (uid, end, days)
            ).rowcount:
                a.notify(
                    uid,
                    "Срок действия вашей подписки истёк."
                    if not days
                    else f"До окончания подписки осталось не более {days} сут.",
                )


def record(a, node, ts, batch):
    """Private collector input. Rates in bps and monotone cumulative bytes per device/node."""
    require(node in ("DE", "RU") and type(ts) is int and 0 < ts <= a.now())
    with a.db:
        for uuid, online, up, down, total in batch:
            require(
                type(online) is bool
                and all(type(x) is int and 0 <= x < 2**62 for x in (up, down, total))
            )
            a.db.execute(
                """INSERT INTO samples SELECT device,?,?,?,?,?,? FROM device_credentials WHERE uuid=?
    ON CONFLICT(device,node) DO UPDATE SET ts=excluded.ts,online=excluded.online,up=excluded.up,
    down=excluded.down,total=max(samples.total,excluded.total) WHERE excluded.ts>samples.ts""",
                (node, ts, online, up, down, total, uuid),
            )


def metrics(a, device):
    rows = a.db.execute("SELECT * FROM samples WHERE device=?", (device,)).fetchall()
    if not rows:
        return None
    fresh = [r for r in rows if a.now() - r["ts"] <= 15]
    return {
        "ts": max(r["ts"] for r in rows),
        "online": any(r["online"] for r in fresh) if fresh else None,
        "up": sum(r["up"] for r in fresh),
        "down": sum(r["down"] for r in fresh),
        "total": sum(r["total"] for r in rows),
    }


def operations(a, actor):
    admin(a, actor)
    return {
        "nodes": [
            dict(r)
            for r in a.db.execute(
                "SELECT node,version,acknowledged,updated FROM node_state"
            )
        ],
        "events": [
            dict(r)
            for r in a.db.execute(
                """SELECT ts,event FROM security_events UNION ALL SELECT ts,action FROM admin_audit ORDER BY ts DESC LIMIT 20"""
            )
        ],
    }
