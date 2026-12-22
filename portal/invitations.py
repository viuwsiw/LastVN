"""Private Telegram invitations for the existing DE portal."""

import secrets
import re
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS portal_invites(
 ref TEXT PRIMARY KEY, sponsor TEXT NOT NULL, target TEXT NOT NULL COLLATE NOCASE,
 status TEXT NOT NULL, token TEXT UNIQUE, expires INTEGER, recipient TEXT UNIQUE, created INTEGER NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS portal_open_target ON portal_invites(target)
 WHERE status IN ('PENDING','APPROVED','AWAITING_REGISTRATION');
CREATE TABLE IF NOT EXISTS portal_signup(
 browser TEXT PRIMARY KEY, ref TEXT NOT NULL, uid INTEGER, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS portal_prompt(uid INTEGER PRIMARY KEY, expires INTEGER);
"""


def expire(db):
    now = int(time.time())
    db.execute(
        "UPDATE portal_invites SET status='EXPIRED',token=NULL WHERE status IN ('APPROVED','AWAITING_REGISTRATION') AND expires<=?",
        (now,),
    )
    db.execute("DELETE FROM portal_signup WHERE expires<=?", (now,))
    db.execute("DELETE FROM portal_prompt WHERE expires<=?", (now,))


def sponsor(a, db, uid):
    row = db.execute(
        "SELECT name,binding FROM users JOIN telegram USING(name) WHERE uid=?", (uid,)
    ).fetchone()
    item = a.catalog().get(row["name"]) if row else None
    a.check(
        item and item["active"] and row["binding"] == a.digest(item["token"]),
        "Нужна активная подписка с привязанным Telegram.",
    )
    return row["name"]


def send(a, uid, text, buttons=()):
    options = {"protect_content": True, "link_preview_options": {"is_disabled": True}}
    if buttons:
        options["reply_markup"] = {
            "inline_keyboard": [
                [{"text": label, "callback_data": data}] for label, data in buttons
            ]
        }
    a.tg.call(a.tg.token, "sendMessage", chat_id=uid, text=text, **options)


LABELS = {
    "PENDING": "На рассмотрении",
    "APPROVED": "Согласована",
    "AWAITING_REGISTRATION": "Ждём регистрацию",
    "REGISTERED": "Нужна подписка",
    "ACTIVE": "Активна",
    "CANCELLED": "Отозвана",
    "EXPIRED": "Истекла",
    "REJECTED": "Отклонена",
}


def show(a, db, uid, row, admin, message=None):
    ref = row["ref"]
    state = row["status"]
    buttons = []
    if admin and state == "PENDING":
        buttons = [
            ("Согласовать", "iv:approve:" + ref),
            ("Отклонить", "iv:reject:" + ref),
        ]
    if not admin and state in ("APPROVED", "AWAITING_REGISTRATION"):
        buttons = [
            (
                "Получить ссылку" if state == "APPROVED" else "Заменить ссылку",
                "iv:issue:" + ref,
            )
        ]
    if state in ("APPROVED", "AWAITING_REGISTRATION", "PENDING"):
        buttons.append(("Отозвать", "iv:cancel:" + ref))
    text = "@" + row["target"] + " · " + LABELS[state]
    if admin and state == "REGISTERED":
        text += (
            "\nЛогин: "
            + row["recipient"]
            + ". Создайте подписку с этим логином в LastOS, затем подтвердите привязку."
        )
        buttons.append(("Привязать подписку", "iv:activate:" + ref))
    buttons.append(("‹ К заявкам", "/requests" if admin else "/invites"))
    a.tg.screen(uid, message, text, [[button] for button in buttons])


def handle(a, db, uid, action, cb, message=None):
    prompt = (
        not cb
        and not action.startswith("/")
        and db.execute(
            "SELECT 1 FROM portal_prompt WHERE uid=? AND expires>?", (uid, time.time())
        ).fetchone()
    )
    if not (
        prompt
        or action in ("/invite", "/invites", "/requests")
        or action.startswith("/invite ")
        or (cb and action.startswith("iv:"))
    ):
        return False
    try:
        a.check(a.OIDC, "Регистрация по приглашениям пока недоступна.")
        admin = a.tg.authorized(a, db, uid)
        page = 0
        nav = re.fullmatch(r"iv:page:(requests|invites):([0-9]{1,9})", action) if cb else None
        if nav:
            action, page = "/" + nav[1], int(nav[2])
        with db:
            db.execute("BEGIN IMMEDIATE")
            expire(db)
            view = re.fullmatch("iv:(mine|review):([a-f0-9]{20})", action) if cb else None
            if view:
                row = db.execute("SELECT * FROM portal_invites WHERE ref=?", (view[2],)).fetchone()
                a.check(row, "Заявка не найдена.")
                if view[1] == "review":
                    a.check(admin)
                else:
                    a.check(sponsor(a, db, uid) == row["sponsor"])
            elif action == "/requests":
                a.check(admin)
                rows = db.execute(
                    "SELECT * FROM portal_invites WHERE status IN ('PENDING','REGISTERED','APPROVED','AWAITING_REGISTRATION') ORDER BY created DESC, ref DESC LIMIT 11 OFFSET ?", (page*10,)
                ).fetchall()
            elif action == "/invites":
                name = sponsor(a, db, uid)
                rows = db.execute(
                    "SELECT * FROM portal_invites WHERE sponsor=? ORDER BY created DESC, ref DESC LIMIT 11 OFFSET ?",
                    (name,page*10),
                ).fetchall()
            elif action == "/invite":
                sponsor(a, db, uid)
                db.execute(
                    "INSERT OR REPLACE INTO portal_prompt VALUES(?,?)",
                    (uid, int(time.time()) + 300),
                )
            elif prompt or action.startswith("/invite "):
                name = sponsor(a, db, uid)
                target = (
                    action.removeprefix("/invite ").strip().removeprefix("@").lower()
                )
                a.check(
                    re.fullmatch("[a-z][a-z0-9_]{4,31}", target),
                    "Введите имя Telegram без пробелов.",
                )
                owner = a.tg.owner()
                a.check(
                    owner and a.tg.authorized(a, db, owner),
                    "Приём заявок временно недоступен.",
                )
                a.check(
                    (admin and uid == owner and name == "mama_test") or db.execute(
                        "SELECT count(*) FROM portal_invites WHERE sponsor=? AND created>?",
                        (name, time.time() - 86400),
                    ).fetchone()[0]
                    < 10,
                    "Лимит заявок на сегодня исчерпан.",
                )
                ref = secrets.token_hex(10)
                a.check(
                    db.execute(
                        "INSERT OR IGNORE INTO portal_invites(ref,sponsor,target,status,created) VALUES(?,?,?,'PENDING',?)",
                        (ref, name, target, int(time.time())),
                    ).rowcount,
                    "Заявка на подключение данного пользователя уже находится на рассмотрении.",
                )
                db.execute("DELETE FROM portal_prompt WHERE uid=?", (uid,))
                row = db.execute(
                    "SELECT * FROM portal_invites WHERE ref=?", (ref,)
                ).fetchone()
            else:
                match = re.fullmatch(
                    "iv:(approve|reject|issue|cancel|activate):([a-f0-9]{20})", action
                )
                a.check(match)
                op, ref = match.groups()
                row = db.execute(
                    "SELECT * FROM portal_invites WHERE ref=?", (ref,)
                ).fetchone()
                a.check(row, "Заявка не найдена.")
                dest = db.execute(
                    "SELECT uid FROM telegram WHERE name=?", (row["sponsor"],)
                ).fetchone()
                a.check(dest)
                state = row["status"]
                token = None
                expires = row["expires"]
                if op == "issue":
                    a.check(
                        sponsor(a, db, uid) == row["sponsor"]
                        and state in ("APPROVED", "AWAITING_REGISTRATION")
                    )
                    token = secrets.token_urlsafe(32)
                    state = "AWAITING_REGISTRATION"
                elif op == "cancel":
                    a.check(
                        (admin or dest[0] == uid)
                        and state in ("PENDING", "APPROVED", "AWAITING_REGISTRATION")
                    )
                    state = "CANCELLED"
                elif op == "activate":
                    a.check(admin and state == "REGISTERED")
                    item = a.catalog().get(row["recipient"])
                    a.check(
                        item and item["active"],
                        "Сначала создайте активную подписку в LastOS.",
                    )
                    a.check(
                        db.execute(
                            "UPDATE users SET binding=? WHERE name=? AND binding IS NULL",
                            (a.digest(item["token"]), row["recipient"]),
                        ).rowcount
                    )
                    state = "ACTIVE"
                else:
                    a.check(admin and state == "PENDING")
                    state = "APPROVED" if op == "approve" else "REJECTED"
                    if state == "APPROVED":
                        expires = int(time.time()) + 86400
                db.execute("DELETE FROM portal_signup WHERE ref=?", (ref,))
                db.execute(
                    "UPDATE portal_invites SET status=?,expires=?,token=? WHERE ref=?",
                    (state, expires, a.digest(token) if token else None, ref),
                )
                row = db.execute(
                    "SELECT * FROM portal_invites WHERE ref=?", (ref,)
                ).fetchone()
        if view:
            show(a, db, uid, row, view[1] == "review", message)
        elif action in ("/requests", "/invites"):
            review = action == "/requests"
            prefix = "iv:review:" if review else "iv:mine:"
            title = "Заявки на подключение" if review else "Мои заявки"
            text = title + (f"\nСтраница {page+1}" if rows else "\nЗаявок пока нет.")
            buttons = [[("@" + r["target"] + " · " + LABELS[r["status"]], prefix + r["ref"])] for r in rows[:10]]
            moves = []
            if page:
                moves.append(("← Назад", f"iv:page:{action[1:]}:{page-1}"))
            if len(rows)>10:
                moves.append(("Далее →", f"iv:page:{action[1:]}:{page+1}"))
            if moves:
                buttons.append(moves)
            buttons.append([("‹ Админ-панель", "live") if review else ("‹ Мой аккаунт", "account")])
            a.tg.screen(uid, message, text, buttons)
        elif action == "/invite":
            a.tg.screen(uid, message, "Пригласить пользователя\nПришлите имя Telegram без @ в течение 5 минут.", [[("Отмена", "account")]])
        elif prompt or action.startswith("/invite "):
            send(a, uid, "Заявка направлена администратору на рассмотрение.", [("Мои заявки", "/invites")])
            show(a, db, owner, row, True)
        elif token:
            send(
                a,
                uid,
                "Одноразовая ссылка действует 24 часа с момента одобрения. Старые ссылки недействительны.\nhttps://lastvn.ru/#invite="
                + token,
            )
        else:
            show(a, db, uid, row, admin)
            if dest[0] != uid:
                show(a, db, dest[0], row, False)
    except a.Problem as exc:
        send(a, uid, str(exc), [("Мой аккаунт", "account")])
    return True


def start(a, db, browser, token):
    expire(db)
    row = db.execute(
        "SELECT ref FROM portal_invites WHERE token=? AND status='AWAITING_REGISTRATION' AND expires>?",
        (a.digest(token), time.time()),
    ).fetchone()
    a.check(row, "Приглашение недействительно или истекло.")
    db.execute(
        "INSERT INTO portal_signup VALUES(?,?,NULL,?)",
        (a.digest(browser), row[0], int(time.time()) + 300),
    )


def confirm(a, db, browser, uid, username):
    a.check(isinstance(username, str) and username and uid != a.tg.owner())
    a.check(not db.execute("SELECT 1 FROM telegram WHERE uid=?", (uid,)).fetchone())
    a.check(
        db.execute(
            """UPDATE portal_signup SET uid=? WHERE browser=? AND uid IS NULL AND expires>?
      AND ref IN (SELECT ref FROM portal_invites WHERE target=? AND status='AWAITING_REGISTRATION' AND expires>?)""",
            (uid, a.digest(browser), time.time(), username, time.time()),
        ).rowcount
    )


def register(a, db, browser, form):
    name = form.get("login", "").strip()
    a.check(a.LOGIN.fullmatch(name) and name.lower() != a.tg.ADMIN and browser)
    query = """SELECT s.ref,s.uid FROM portal_signup s JOIN portal_invites i USING(ref)
        WHERE s.browser=? AND s.uid IS NOT NULL AND s.expires>? AND i.expires>? AND i.status='AWAITING_REGISTRATION'"""

    def pending():
        now = time.time()
        row = db.execute(query, (a.digest(browser), now, now)).fetchone()
        a.check(row, "Подтвердите приглашение в Telegram заново.")
        return row

    pending()
    salt, pw = a.new_password(form.get("password", ""))
    with db:
        db.execute("BEGIN IMMEDIATE")
        row = pending()
        a.check(
            name not in a.catalog()
            and not db.execute("SELECT 1 FROM users WHERE name=?", (name,)).fetchone(),
            "Выберите другой логин.",
        )
        a.check(
            not db.execute(
                "SELECT 1 FROM telegram WHERE uid=?", (row["uid"],)
            ).fetchone()
        )
        db.execute("INSERT INTO users VALUES(?,?,?,NULL,NULL)", (name, salt, pw))
        db.execute("INSERT INTO telegram VALUES(?,?)", (name, row["uid"]))
        db.execute(
            "UPDATE portal_invites SET status='REGISTERED',recipient=?,token=NULL WHERE ref=?",
            (name, row["ref"]),
        )
        db.execute("DELETE FROM portal_signup WHERE ref=?", (row["ref"],))
        return a.session(db, name)
