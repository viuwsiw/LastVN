"""Offline browser -> portal gateway -> Auth socket -> synthetic SQLite."""

import json
import os
import subprocess
import sys
import tempfile
import time
from email.message import Message
from functools import partial
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

from playwright.sync_api import sync_playwright

from adapters import Bot, rpc
from auth import DAY, Auth, Denied, password
from gateway import process
from service import ORIGIN

HERE = Path(__file__).parent.resolve()
PW = "synthetic-only-123"


def provider_fixture(root):
    from oidc import Telegram
    from service import serve

    class TestProvider(Telegram):
        def verify(self, code, verifier, nonce):
            assert code == "test-code" and verifier and nonce
            return "sub-tester", 43, "tester"

    class TestMail:
        def confirm(self, address, code):
            assert address == "tester@example.test"
            (root / "verify").write_text(code)

        def __call__(self, address, token):
            assert address == "tester@example.test"
            (root / "reset").write_text(token)

    serve(root, Auth(root / "control.db", TestProvider("123", "unit-test"), TestMail()))


def run(root):
    db = Auth(root / "control.db")
    for name, role, tg in [("alice", "USER", 41), ("admin", "ADMIN", 42)]:
        with db.db:
            db.db.execute(
                "INSERT INTO users VALUES(?,?,?,?,?)",
                (name, name, password(PW), None, role),
            )
            db.db.execute(
                "INSERT INTO subscriptions VALUES(?,'ACTIVE',?)", (name, db.now() + DAY)
            )
            db.db.execute("INSERT INTO user_identities VALUES(?,?,?)", (name, name, tg))
    db.db.close()
    (root / "auth.json").write_text("{}")
    call = partial(rpc, root=root)
    env = dict(
        os.environ,
        RUNTIME_DIRECTORY=str(root),
        STATE_DIRECTORY=str(root),
        CREDENTIALS_DIRECTORY=str(root),
    )
    with subprocess.Popen(
        [
            sys.executable,
            "-B",
            str(HERE / "browser_flow.py"),
            "--synthetic-worker",
            str(root),
        ],
        env=env,
    ) as proc:
        try:
            for _ in range(150):
                if (root / "bot.sock").exists():
                    break
                time.sleep(0.02)
            with sync_playwright() as pw:
                browser = pw.chromium.launch(
                    executable_path="/usr/bin/chromium", args=["--no-sandbox"]
                )
                try:
                    exercise(browser, call, root)
                finally:
                    browser.close()
        finally:
            proc.terminate()


def exercise(browser, call, root):
    errors = []
    page = browser.new_page(viewport={"width": 390, "height": 844})
    page.set_default_timeout(4500)
    page.on("pageerror", lambda e: errors.append(str(e)))

    def route(r):
        req = r.request
        uri = urlsplit(req.url)
        if uri.hostname == "oauth.telegram.org":
            query = parse_qs(uri.query)
            assert query["code_challenge_method"] == ["S256"]
            callback = (
                ORIGIN
                + "/auth/telegram/callback?"
                + urlencode({"state": query["state"][0], "code": "test-code"})
            )
            return r.fulfill(
                content_type="text/html",
                body="<script>location.replace(" + json.dumps(callback) + ")</script>",
            )
        assert uri.hostname == "lastvn.ru"
        if uri.path == "/":
            return r.fulfill(
                path=HERE.parent / "portal/control.html", content_type="text/html"
            )
        data = req.post_data_buffer or b""
        assert PW.encode() not in data
        headers = Message()
        for k, v in req.all_headers().items():
            headers[k] = v
        if not headers.get("Host"):
            headers["Host"] = "lastvn.ru"
        headers["X-Real-IP"] = "192.0.2.1"
        try:
            status, out, body = process(
                "admin" if uri.path.startswith("/admin/") else "client",
                req.method,
                uri.path + ("?" + uri.query if uri.query else ""),
                headers,
                data,
                call,
                lambda *a: {},
            )
        except Denied:
            return r.fulfill(status=403, json={"error": "denied"})
        for k, v in out:
            if k == "Set-Cookie":
                for cookie in SimpleCookie(v).values():
                    if cookie.value:
                        page.context.add_cookies(
                            [
                                {
                                    "name": cookie.key,
                                    "value": cookie.value,
                                    "domain": "lastvn.ru",
                                    "path": "/",
                                    "httpOnly": True,
                                    "secure": True,
                                    "sameSite": "Lax",
                                }
                            ]
                        )
                    else:
                        page.context.clear_cookies(name=cookie.key)
        if status == 303:
            assert dict(out)["Location"] == "/#telegram"
            return r.fulfill(
                content_type="text/html",
                body="<script>location.replace('/#telegram')</script>",
            )
        r.fulfill(status=status, content_type="application/json", body=json.dumps(body))

    page.route("**/*", route)

    def click(text):
        page.get_by_role("button", name=text, exact=True).click()

    def fill(name, value):
        page.locator("#panel input[name=" + name + "]").fill(value)

    def login(name):
        fill("identifier", name)
        fill("password", PW)
        click("Войти")
        page.locator("#panel h2").get_by_text(name, exact=True).wait_for()
        assert "lastvn_session" not in page.evaluate("document.cookie")

    page.goto(ORIGIN + "/#account")
    login("alice")
    assert not page.get_by_text("Заявки на подключение").count()
    click("Подписка и устройства")
    click("Добавить устройство")
    fill("password", PW)
    click("Подтвердить")
    enrollment = page.locator("input[name=link]").input_value()
    page.goto(enrollment)
    fill("label", "Phone")
    fill("password", PW)
    click("Подтвердить")
    assert page.locator("input[name=link]").input_value().startswith(ORIGIN + "/sub/")
    click("Вернуться в кабинет")
    click("Мои приглашения")
    fill("username", "@tester")
    click("Пригласить пользователя")
    page.get_by_text("@tester · На рассмотрении").wait_for()
    click("Вернуться в кабинет")
    click("Выйти")
    login("admin")
    click("Заявки на подключение")
    click("Согласовать")
    fill("password", PW)
    click("Завершить в боте")
    page.get_by_text("Для завершения", exact=False).wait_for()
    messages = []
    bot = Bot(lambda method, **data: messages.append(data), call)
    msg = {"from": {"id": 42}, "chat": {"type": "private", "id": 42}, "text": "/admin"}
    bot.handle({"message": msg})
    action = messages[-1]["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
    assert action.startswith("confirm:")
    bot.handle(
        {
            "callback_query": {
                "id": "one",
                "message": msg,
                "from": msg["from"],
                "data": action,
            }
        }
    )
    assert messages[-1]["text"] == "Решение принято."
    click("Вернуться в кабинет")
    click("Заявки на подключение")
    page.get_by_text("@tester · Согласована").wait_for()
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    click("Вернуться в кабинет")
    click("Выйти")
    login("alice")
    click("Мои приглашения")
    click("Получить ссылку на 24 часа")
    url = page.locator("input[name=link]").input_value()
    click("Вернуться в кабинет")
    click("Выйти")
    page.get_by_text("Вход", exact=True).first.wait_for()
    page.goto(url)
    click("Подтвердить через Telegram")
    fill("login", "tester")
    assert "invite=" not in page.url
    fill("password", PW)
    click("Зарегистрироваться")
    page.get_by_text("Регистрация завершена", exact=False).wait_for()
    login("tester")
    page.get_by_text("Ожидается активация подписки").wait_for()
    click("Привязать почту")
    fill("mail", "tester@example.test")
    fill("password", PW)
    click("Запросить код")
    page.locator("input[name=code]").wait_for()
    fill("code", (root / "verify").read_text())
    click("Подтвердить")
    page.get_by_text("tester@example.test", exact=True).wait_for()
    click("Выйти")
    click("Установить новый пароль")
    fill("mail", "tester@example.test")
    click("Отправить ссылку")
    page.get_by_text("Если почта подтверждена", exact=False).wait_for()
    page.goto(ORIGIN + "/#reset=" + (root / "reset").read_text())
    page.get_by_text("Новый пароль", exact=True).wait_for()
    fill("password", PW + "changed")
    click("Сменить пароль")
    page.get_by_text("Пароль изменён", exact=False).wait_for()
    fill("identifier", "tester@example.test")
    fill("password", PW + "changed")
    click("Войти")
    page.get_by_text("Ожидается активация подписки").wait_for()
    assert not errors, errors
    print("BROWSER_FLOW_OK")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--synthetic-worker"]:
        provider_fixture(Path(sys.argv[2]))
        sys.exit()
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(tmp))
