"""Private clients for the web process and Telegram poller. No public listener."""

import json
import os
import secrets
import socket
from datetime import UTC
from pathlib import Path
from urllib.parse import parse_qs

from auth import COOKIE, Denied, require
from oidc import CALLBACK
from service import ORIGIN
from subscriptions import TITLES

RUN = Path(os.environ.get("LASTVN_AUTH_RUN", "/run/lastvn-auth"))


def rpc(channel, payload, root=RUN):
    require(channel in ("client", "admin", "bot"))
    if channel == "client" and payload["op"] == "callback":
        channel = "callback"
    data = json.dumps(payload).encode() + b"\n"
    require(len(data) <= 16384)
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(15)
        sock.connect(str(root / (channel + ".sock")))
        sock.sendall(data)
        with sock.makefile("rb") as f:
            reply = json.loads(f.readline(1 << 20))
    require("result" in reply)
    return reply["result"]


BROWSER = "__Host-lastvn_browser"
PROOF = "__Host-lastvn_proof"


def transient(name, value, ttl):
    return f"{name}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={ttl}"


def web(channel, method, path, headers, cookies, raw, trusted_ip, call=rpc):
    """Return status, response header pairs and JSON object. No credential in JSON."""
    require(channel in ("client", "admin"))
    require(headers.get("Host") == "lastvn.ru")
    out = [
        ("Cache-Control", "no-store"),
        ("Referrer-Policy", "no-referrer"),
        ("X-Content-Type-Options", "nosniff"),
    ]
    browser = cookies.get(BROWSER, "")
    payload = {
        "origin": ORIGIN,
        "peer": trusted_ip,
        "agent": headers.get("User-Agent", "")[:512],
        "browser": browser,
        "session": cookies.get(COOKIE, ""),
    }
    if method == "GET":
        route, _, query = path.partition("?")
        require(
            channel == "client"
            and ORIGIN + route == CALLBACK
            and browser
            and len(query) < 8192
        )
        q = parse_qs(query, max_num_fields=8)
        require(len(q.get("state", [])) == len(q.get("code", [])) == 1)
        # OIDC uses one-use state bound to the browser in lieu of an Origin header.
        proof = call(
            "client",
            dict(
                payload,
                op="callback",
                csrf_ok=True,
                redirect=CALLBACK,
                form={"code": q["code"][0], "state": q["state"][0]},
            ),
        )
        out.extend(
            [("Set-Cookie", transient(PROOF, proof, 120)), ("Location", "/#telegram")]
        )
        return 303, out, None
    require(
        method == "POST"
        and path == ("/admin/api/" if channel == "admin" else "/account/")
    )
    require(
        headers.get("Origin") == ORIGIN
        and headers.get("Sec-Fetch-Site", "same-origin") == "same-origin"
    )
    require(
        headers.get("Content-Type", "").split(";")[0].strip() == "application/json"
        and len(raw) <= 8192
    )
    form = json.loads(raw)
    require(isinstance(form, dict))
    op = form.pop("op")
    require(op != "callback")
    if op == "begin":
        browser = secrets.token_urlsafe(32)
        payload["browser"] = browser
        out.append(("Set-Cookie", transient(BROWSER, browser, 300)))
    form.pop("proof", None)
    if op in ("bind", "register") or (
        op in ("login", "recover") and form.get("telegram") is True
    ):
        require(browser and cookies.get(PROOF))
        form["token" if op == "recover" else "proof"] = cookies[PROOF]
        out.append(("Set-Cookie", transient(PROOF, "", 0)))
    payload.update(
        op=op,
        form=form,
        csrf_ok=True,
        fingerprint=str(form.pop("fingerprint", ""))[:256],
    )
    result = call(channel, payload)
    if op == "login" or op in ("logout", "logout_all"):
        out.append(("Set-Cookie", result["set_cookie"]))
        result = {"ok": True}
    return 200, out, result


LABELS = {
    "PENDING": "На рассмотрении",
    "APPROVED": "Согласована",
    "REJECTED": "Отклонена",
    "AWAITING_REGISTRATION": "Ожидает регистрации",
    "REGISTERED": "Ожидает активации",
    "ACTIVE": "Активна",
    "CANCELLED": "Отменена",
    "EXPIRED": "Истекла",
}


class Bot:
    """Transport callbacks use the existing Telegram call(method, **params) convention."""

    def __init__(self, send, call=rpc):
        self.send = send
        self.call = call
        self.waiting = set()

    def handle(self, update):
        cb = update.get("callback_query")
        msg = cb.get("message", {}) if cb else update.get("message", {})
        uid = (cb or msg).get("from", {}).get("id")
        chat = msg.get("chat", {})
        if not uid or chat.get("type") != "private" or chat.get("id") != uid:
            return
        if cb:
            try:
                self.send("answerCallbackQuery", callback_query_id=cb["id"])
            except (OSError, RuntimeError):
                pass

        def ask(op, **form):
            return self.call(
                "bot", {"sender": uid, "chat": uid, "op": op, "form": form}
            )

        action = cb["data"] if cb else msg.get("text", "").strip()
        rows = []
        try:
            if not cb and uid in self.waiting and not action.startswith("/"):
                self.waiting.remove(uid)
                text = ask("invite", username=action)
            elif action == "plan" or action == "/plan":
                plan = ask("plan")
                if plan:
                    from datetime import datetime

                    date = datetime.fromtimestamp(plan["expires"], UTC).strftime(
                        "%d.%m.%Y %H:%M UTC"
                    )
                    status = (
                        "Истекла"
                        if plan["expired"]
                        else {
                            "ACTIVE": "Активна",
                            "PAUSED": "Приостановлена",
                            "BLOCKED": "Заблокирована",
                            "BLOCKED_PAUSED": "Заблокирована",
                        }[plan["status"]]
                    )
                    text = f"{status} · срок до {date} · до {plan['mbps']} Мбит/с · устройств {len(plan['devices'])}/3"
                    for d in plan["devices"]:
                        text += "\n" + d["label"]
                        m = d["stats"]
                        if m:
                            text += f" · {m['total'] / 1e6:.1f} МБ"
                            if m["online"] is not None:
                                text += f" · ↓ {m['down'] / 1e6:.2f} ↑ {m['up'] / 1e6:.2f} Мбит/с"
                            else:
                                text += " · нет свежих данных"
                else:
                    text = "Ожидается активация подписки"
            elif action in ("/plans", "plans"):
                text = "Подтверждение изменений подписок из кабинета"
                for g in ask("plans")[:10]:
                    title = TITLES[g["verb"]] + " · " + g["login"]
                    if g["verb"] == "extend":
                        title += " · " + str(g["days"]) + " дн."
                    rows.append(
                        [{"text": title, "callback_data": "approve_plan:" + g["id"]}]
                    )
            elif cb and action.startswith("approve_plan:"):
                ask("approve_plan", grant=action.split(":")[1])
                text = "Подписка обновлена."
            elif cb and action == "invite":
                ask("requests")
                self.waiting.add(uid)
                text = "Укажите имя пользователя Telegram без символа @."
            elif cb and action.startswith("confirm:"):
                ask("confirm", grant=action[8:])
                text = "Решение принято."
            elif cb and action.startswith("issue:"):
                text = ask("issue", id=action[6:])
            else:
                self.waiting.discard(uid)
                admin = action in ("/admin", "queue")
                page = (
                    int(action.split(":")[1])
                    if cb and action.startswith(("queue:", "requests:"))
                    else 0
                )
                admin = admin or (cb and action.startswith("queue:"))
                items = ask("queue" if admin else "requests")
                require(0 <= page <= len(items) // 10)
                lines = ["Заявки на подключение" if admin else "Мои приглашения"]
                for item in items[page * 10 : page * 10 + 10]:
                    label = "@" + item["username"]
                    lines.append(label + " · " + LABELS[item["status"]])
                    if not admin and item["status"] == "APPROVED":
                        rows.append(
                            [
                                {
                                    "text": "Получить приглашение для " + label,
                                    "callback_data": "issue:" + item["id"],
                                }
                            ]
                        )
                    if admin and item.get("approval"):
                        grant = item["approval"]
                        title = {
                            "APPROVED": "Согласовать",
                            "REJECTED": "Отклонить",
                            "CANCELLED": "Отменить",
                            "ACTIVE": "Активировать",
                        }[grant["action"]]
                        rows.append(
                            [
                                {
                                    "text": title + " " + label,
                                    "callback_data": "confirm:" + grant["token"],
                                }
                            ]
                        )
                section = "queue" if admin else "requests"
                nav = []
                if page:
                    nav.append(
                        {
                            "text": "Назад",
                            "callback_data": section + ":" + str(page - 1),
                        }
                    )
                if (page + 1) * 10 < len(items):
                    nav.append(
                        {
                            "text": "Далее",
                            "callback_data": section + ":" + str(page + 1),
                        }
                    )
                if nav:
                    rows.append(nav)
                text = "\n".join(lines)
                if admin:
                    rows.append(
                        [{"text": "Управление подписками", "callback_data": "plans"}]
                    )
                if not admin:
                    rows.append(
                        [{"text": "Пригласить пользователя", "callback_data": "invite"}]
                    )
        except (Denied, ValueError, OSError):
            text = "Действие недоступно. Проверьте привязку Telegram и статус подписки."
        rows.append([{"text": "Моя подписка", "callback_data": "plan"}])
        rows.append([{"text": "Мои приглашения", "callback_data": "requests"}])
        self.send(
            "sendMessage",
            chat_id=uid,
            text=text,
            protect_content=True,
            link_preview_options={"is_disabled": True},
            reply_markup={"inline_keyboard": rows},
        )

    def deliver(self):
        for item in self.call("bot", {"op": "notifications"}):
            try:
                self.send(
                    "sendMessage",
                    chat_id=item["telegram"],
                    text=item["body"],
                    protect_content=True,
                )
            except (OSError, RuntimeError):
                self.call("bot", {"op": "retry", "form": {"id": item["id"]}})
                continue
            self.call("bot", {"op": "delivered", "form": {"id": item["id"]}})
