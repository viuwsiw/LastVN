"""One private socket per caller. No TCP listener and no raw HTTP headers."""

import json
import os
import socketserver
import sqlite3
import sys
import time
from pathlib import Path

import incidents
import subscriptions as subs
from auth import Auth, Denied, context, cookie, require
from oidc import Telegram
from shield import Heartbeat

ORIGIN = "https://lastvn.ru"
ERROR = {"error": "Запрос отклонён. Проверьте данные или выполните повторный вход."}


def dispatch(auth, channel, data):
    op = data["op"]
    form = data.get("form", {})
    if channel == "client" and op == "profile_fetch" and data.get("internal") is True:
        import base64
        import re
        from urllib.parse import urlsplit

        require(re.fullmatch("[A-Za-z0-9_-]{43}", form["token"]))
        uuid = subs.credential(auth, form["token"])
        templates = json.loads(
            (Path(os.environ["CREDENTIALS_DIRECTORY"]) / "profiles.json").read_text()
        )
        require(isinstance(templates, list) and 0 < len(templates) <= 32)
        lines = []
        for t in templates:
            require(
                t.startswith("vless://{uuid}@")
                and t.isascii()
                and t.isprintable()
                and "sslip.io" not in t.lower()
                and urlsplit(t).hostname
            )
            lines.append(t.replace("{uuid}", uuid))
        return base64.b64encode("\n".join(lines).encode()).decode()
    if channel == "bot":
        if op == "notifications":
            return [
                dict(r)
                for r in auth.db.execute(
                    """SELECT n.id,n.body,i.telegram FROM notices n
                JOIN user_identities i ON i.uid=n.uid
                LEFT JOIN notification_retry r ON r.id=n.id
                WHERE coalesce(r.next_try,0)<=?
                ORDER BY n.id LIMIT 20""",
                    (auth.now(),),
                )
            ]
        if op == "retry":
            with auth.db:
                auth.db.execute(
                    """INSERT INTO notification_retry(id,tries,next_try)
                    SELECT id,1,?+30 FROM notices WHERE id=?
                    ON CONFLICT(id) DO UPDATE SET tries=min(tries+1,8),
                    next_try=?+min(3600,30*(1<<tries))""",
                    (auth.now(), form["id"], auth.now()),
                )
            return
        if op == "delivered":
            with auth.db:
                auth.db.execute("DELETE FROM notices WHERE id=?", (form["id"],))
            return
        # The bot adapter obtains this ID from a verified private Telegram update.
        tg = data["sender"]
        require(type(tg) is int and tg == data["chat"])
        row = auth.row("SELECT uid FROM user_identities WHERE telegram=?", tg)
        require(row)
        uid = row[0]
        if op == "plan":
            return subs.view(auth, uid)
        if op == "plans":
            subs.admin(auth, uid)
            return [
                dict(r)
                for r in auth.db.execute(
                    """SELECT g.id,u.login,g.verb,g.days FROM sub_grants g JOIN users u ON g.uid=u.id WHERE actor=? AND until_ts>?""",
                    (uid, auth.now()),
                )
            ]
        if op == "approve_plan":
            require(isinstance(form["grant"], str) and form["grant"])
            return subs.change(auth, uid, {}, grant=form["grant"])
        if op == "requests":
            return auth.list_requests(uid)
        if op == "queue":
            items = auth.list_requests(uid, True)
            approvals = {
                r["target"]: dict(r)
                for r in auth.db.execute(
                    "SELECT token,target,action FROM approvals WHERE uid=? AND expires>?",
                    (uid, auth.now()),
                )
            }
            for item in items:
                item["approval"] = approvals.get(item["id"])
            return items
        if op == "confirm":
            return auth.confirm_bot(uid, form["grant"])
        if op == "invite":
            return auth.invite(uid, form["username"])
        if op == "issue":
            return auth.issue(uid, form["id"])
        raise Denied()
    require(channel in ("client", "admin"))
    require(data["origin"] == ORIGIN and data["csrf_ok"] is True)
    ctx = context(
        data["peer"], data["agent"], data.get("fingerprint", ""), data.get("asn", "")
    )
    key = data.get("session", "")
    browser = data.get("browser", "")
    if channel == "admin":
        row = auth.current(key, ctx)
        require(row["role"] == "ADMIN")
        if op == "queue":
            return auth.list_requests(row["uid"], True)
        if op == "operations":
            return subs.operations(auth, row["uid"])
        if op == "overview":
            return subs.overview(auth, row["uid"])
        if op in ("manage", "plan_bot", "admin_device"):
            actor = auth.reauth(key, ctx, form["password"])
            if op == "admin_device":
                return subs.device(auth, form["uid"], form, actor)
            form = dict(form, days=int(form["days"]))
            return subs.change(
                auth, actor, form, sid=row["sid"] if op == "plan_bot" else None
            )
        if op == "prepare_bot":
            return auth.prepare_bot(
                key, ctx, form["password"], form["id"], form["action"]
            )
        if op == "decide":
            return auth.decide(key, ctx, form["password"], form["id"], form["action"])
        raise Denied()
    if op == "capabilities":
        return {"telegram": bool(auth.tg), "mail": bool(auth.mailer)}
    if op == "mail_bind":
        return auth.request_mail(key, ctx, form["password"], form["mail"])
    if op == "mail_verify":
        return auth.verify_mail(key, ctx, form["code"])
    if op == "begin":
        return auth.begin(browser, form["purpose"], ctx)
    if op == "callback":
        return auth.callback(browser, form["state"], form["code"], data["redirect"])
    if op == "login":
        return {
            "set_cookie": cookie(
                auth.login(
                    form.get("identifier", ""),
                    form.get("password", ""),
                    ctx,
                    key,
                    browser=browser,
                    proof=form.get("proof", ""),
                )
            )
        }
    if op == "register":
        auth.register(
            browser, form["proof"], form["token"], form["login"], form["password"]
        )
        return
    if op == "recover":
        return auth.recover(
            form["token"],
            form["password"],
            ctx,
            browser if form.get("telegram") else "",
        )
    if op == "mail_reset":
        return auth.request_reset(form["mail"], ctx)
    if op == "bind":
        return auth.bind(key, ctx, form["password"], browser, form["proof"])
    if op in ("logout", "logout_all"):
        auth.logout(key, ctx, op == "logout_all")
        return {"set_cookie": cookie()}
    uid = auth.current(key, ctx)["uid"]
    if op == "device":
        return subs.device(auth, auth.reauth(key, ctx, form["password"]), form)
    if op == "plan":
        return subs.view(auth, uid)
    if op == "me":
        user = auth.row("SELECT login,role,mail FROM users WHERE id=?", uid)
        subscription = auth.row(
            "SELECT status,expires FROM subscriptions WHERE uid=?", uid
        )
        return {
            "id": uid,
            "login": user["login"],
            "admin": user["role"] == "ADMIN",
            "mail": user["mail"],
            "expires": auth.current(key, ctx)["expires"],
            "subscription": dict(subscription) if subscription else None,
        }
    if op == "requests":
        return auth.list_requests(uid)
    if op == "invite":
        return auth.invite(uid, form["username"])
    if op == "issue":
        return auth.issue(uid, form["id"])
    raise Denied()


class Handler(socketserver.StreamRequestHandler):
    timeout = 3

    def handle(self):
        try:
            raw = self.rfile.readline(16385)
            require(raw.endswith(b"\n") and len(raw) <= 16384)
            data = json.loads(raw)
            channel = self.server.channel
            require((data.get("op") == "callback") == (channel == "callback"))
            result = dispatch(
                self.server.auth, "client" if channel == "callback" else channel, data
            )
            reply = {"result": result}
        except Exception:  # noqa: BLE001 - prevent disclosure at the private RPC boundary
            reply = ERROR
        self.wfile.write(json.dumps(reply, ensure_ascii=False).encode() + b"\n")


class Server(socketserver.UnixStreamServer):
    def handle_error(self, request, address):
        # Do not log request data.
        print("Ошибка внутреннего запроса", file=sys.stderr)


def provider_loop(server, auth):
    # A Telegram timeout must not block password login or local session checks.
    server.auth = Auth(auth.path, auth.tg, invite_ttl=auth.ttl)
    try:
        server.serve_forever()
    finally:
        server.auth.db.close()


def serve(root, auth):
    import selectors
    import threading
    from contextlib import ExitStack

    with ExitStack() as stack:
        sel = stack.enter_context(selectors.DefaultSelector())
        for channel in ("client", "admin", "bot", "callback"):
            path = root / (channel + ".sock")
            if path.is_socket():
                path.unlink()
            server = stack.enter_context(Server(str(path), Handler))
            group = os.environ.get(
                "LASTVN_"
                + ("CLIENT" if channel == "callback" else channel.upper())
                + "_GROUP"
            )
            if group:
                import grp

                os.chown(path, -1, grp.getgrnam(group).gr_gid)
                os.chmod(path, 0o660)
            server.channel, server.auth = channel, auth
            if channel == "callback":
                threading.Thread(
                    target=provider_loop, args=(server, auth), daemon=True
                ).start()
            else:
                sel.register(server, selectors.EVENT_READ)
        heartbeat = Heartbeat()

        def alerts():
            if "LASTVN_ALERT_DIR" in os.environ:
                try:
                    incidents.drain(auth, Path(os.environ["LASTVN_ALERT_DIR"]))
                except (OSError, sqlite3.Error):
                    print("WATCHDOG_QUEUE_UNAVAILABLE", file=sys.stderr)

        alerts()
        deadline = time.monotonic() + 60
        while True:
            heartbeat.pulse()
            for ready, _ in sel.select(5):
                ready.fileobj.handle_request()
            if time.monotonic() >= deadline:
                auth.cleanup()
                subs.tick(auth)
                alerts()
                deadline = time.monotonic() + 60


if __name__ == "__main__":
    os.umask(0o077)
    directory = Path(os.environ["RUNTIME_DIRECTORY"])
    params = json.loads(
        (Path(os.environ["CREDENTIALS_DIRECTORY"]) / "auth.json").read_text()
    )
    tg = (
        Telegram(params["client_id"], params["secret"])
        if params.get("client_id")
        else None
    )
    mailer = None
    path = Path(os.environ["CREDENTIALS_DIRECTORY"]) / "smtp.json"
    if path.is_file():
        from mail_transport import Mailer

        try:
            mailer = Mailer(path)
        except (ValueError, KeyError, TypeError, OSError):
            print("MAIL_DISABLED", file=sys.stderr)
    previous = None
    if params.get("previous_accounts"):
        from previous import Contacts

        previous = Contacts(params["previous_accounts"])
    auth = Auth(
        Path(os.environ["STATE_DIRECTORY"].split(":")[0]) / "control.db",
        tg,
        mailer,
        previous=previous,
    )
    serve(directory, auth)
