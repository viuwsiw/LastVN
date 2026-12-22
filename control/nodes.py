"""Offline DE/RU policy delivery and bandwidth planner. No host configuration changes."""

import hashlib
import hmac
import json
import math
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from auth import require
from oidc import digest


def snapshot(a, node, key, lease):
    require(node in ("DE", "RU") and type(lease) is int and lease > 0)
    with a.db:
        a.db.execute("BEGIN IMMEDIATE")
        now = a.now()
        rows = [
            [uuid, digest(uid), end]
            for uuid, uid, end in a.db.execute(
                """SELECT c.uuid,d.uid,s.expires FROM subscriptions s JOIN devices d ON s.uid=d.uid JOIN device_credentials c ON c.device=d.id WHERE status='ACTIVE' AND expires>? ORDER BY c.uuid""",
                (now,),
            )
        ]
        fingerprint = hmac.digest(
            key, json.dumps(["desired", node, lease, rows]).encode(), "sha256"
        ).hex()
        pending = a.row(
            "SELECT packet FROM node_delivery WHERE node=? AND fingerprint=? AND renew>?",
            node,
            fingerprint,
            now,
        )
        if pending:
            return pending[0]
        rows = [[uid, group, min(end, now + lease)] for uid, group, end in rows]
        prev = a.row("SELECT version FROM node_state WHERE node=?", node)
        version = prev[0] + 1 if prev else 1
        body = json.dumps([version, now + lease, rows])
        nonce = os.urandom(12)
        packet = nonce + AESGCM(key).encrypt(nonce, body.encode(), node.encode())
        a.db.execute(
            """INSERT INTO node_state VALUES(?,?,0,?,?) ON CONFLICT(node) DO UPDATE SET version=excluded.version,checksum=excluded.checksum,updated=excluded.updated""",
            (node, version, digest(body), now),
        )
        a.db.execute(
            "INSERT OR REPLACE INTO node_delivery VALUES(?,?,?,?)",
            (node, fingerprint, packet, now + max(1, lease // 2)),
        )
    return packet


def accept(db, node, key, packet, now):
    body = AESGCM(key).decrypt(packet[:12], packet[12:], node.encode()).decode()
    version, end, _rows = json.loads(body)
    require(now < end)
    with db:
        db.execute("BEGIN IMMEDIATE")
        db.execute(
            "CREATE TABLE IF NOT EXISTS policy(node TEXT PRIMARY KEY, version INTEGER, body TEXT)"
        )
        old = db.execute(
            "SELECT version,body FROM policy WHERE node=?", (node,)
        ).fetchone()
        require(not old or version > old[0] or (version == old[0] and old[1] == body))
        db.execute("INSERT OR REPLACE INTO policy VALUES(?,?,?)", (node, version, body))
    return version, digest(body)


def receipt(key, node, packet):
    # Domain-separated key for acknowledgements. Bind to the exact ciphertext.
    ack_key = hmac.digest(key, b"LastVN/v1/ack/" + node.encode(), "sha256")
    return hmac.digest(ack_key, hashlib.sha256(packet).digest(), "sha256")


def confirm(a, node, key, packet, proof):
    require(hmac.compare_digest(receipt(key, node, packet), proof))
    body = AESGCM(key).decrypt(packet[:12], packet[12:], node.encode()).decode()
    version, end, _ = json.loads(body)
    require(a.now() < end)
    acknowledge(a, node, version, digest(body))


def acknowledge(a, node, version, checksum):
    with a.db:
        require(
            a.db.execute(
                "UPDATE node_state SET acknowledged=? WHERE node=? AND version=? AND checksum=?",
                (version, node, version, checksum),
            ).rowcount
        )


def allowed(db, node, now):
    row = db.execute("SELECT body FROM policy WHERE node=?", (node,)).fetchone()
    return (
        {uuid: group for uuid, group, end in json.loads(row[0])[2] if end > now}
        if row
        else {}
    )


def render(config, tags, policy):
    # Only dedicated, explicitly selected VLESS inbounds may be reconciled.
    copy = json.loads(json.dumps(config))
    selected = [i for i in copy["inbounds"] if i.get("tag") in tags]
    require(
        tags
        and len(selected) == len(set(tags))
        and {i["tag"] for i in selected} == set(tags)
    )
    for item in selected:
        require(item["protocol"] == "vless")
        require(set(tags[item["tag"]]) <= {"flow", "level"})
        settings = item["settings"]
        require(all(c.get("email", "").startswith("lv-") for c in settings["clients"]))
        settings["clients"] = [
            {"id": uuid, "email": "lv-" + digest(uuid)[:32], **tags[item["tag"]]}
            for uuid in sorted(policy)
        ]
    return copy


def allocate(samples, capacities):
    """Samples (direction,node,subscription,device,mbps). Merge IP families and streams."""
    result = {}
    for direction, node, user, device, rate in samples:
        require(
            direction in ("up", "down")
            and node in capacities
            and math.isfinite(rate)
            and rate >= 0
        )
        k = direction, node, user, device
        result[k] = result.get(k, 0) + rate
    demand = result.copy()
    result = dict.fromkeys(demand, 0.0)
    for direction in ("up", "down"):
        free = dict(capacities)
        require(all(math.isfinite(x) and x >= 0 for x in free.values()))
        quota = {k[2]: 2000.0 for k in demand}
        while True:
            active = [
                k
                for k in demand
                if k[0] == direction
                and demand[k] > 1e-8
                and free[k[1]] > 1e-8
                and quota[k[2]] > 1e-8
            ]
            if not active:
                break
            users = {}
            paths = {}
            for _, n, u, d in active:
                users.setdefault(u, set()).add(d)
                paths[u, d] = paths.get((u, d), 0) + 1
            weights = {k: 1 / (len(users[k[2]]) * paths[k[2], k[3]]) for k in active}
            load = {}
            for k, w in weights.items():
                load[k[1]] = load.get(k[1], 0) + w
            step = min(
                min(quota[u] for u in users),
                min(free[n] / load[n] for n in load),
                min(demand[k] / w for k, w in weights.items()),
            )
            for k, w in weights.items():
                x = step * w
                demand[k] -= x
                result[k] += x
                free[k[1]] -= x
                quota[k[2]] -= x
    return result
