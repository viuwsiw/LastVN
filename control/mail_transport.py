"""Bounded in-memory transport. Jobs never write reset links to disk."""

import json
import queue
import sys
import threading
from email.message import EmailMessage
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parents[1] / "portal"))
import delivery


class Mailer:
    def __init__(self, path):
        self.cfg = json.loads(path.read_text())
        self.sender = (
            self.cfg["postbox"]["sender"] if "postbox" in self.cfg else self.cfg["mail"]
        )
        if "postbox" in self.cfg and not all(
            self.cfg["postbox"].get(k) for k in ("key_id", "secret")
        ):
            raise ValueError("Missing Postbox credentials")
        if not self.sender or (
            "postbox" not in self.cfg and not self.cfg.get("password")
        ):
            raise ValueError("Missing mail credential")
        self.jobs = queue.Queue(64)
        threading.Thread(target=self.worker, daemon=True).start()

    def __call__(self, address, token):
        self.jobs.put_nowait(
            (
                address,
                "Восстановление пароля",
                "Откройте ссылку в течение 10 минут. Если вы не запрашивали смену пароля, не переходите по ссылке.\nhttps://lastvn.ru/#reset="
                + token,
            )
        )

    def confirm(self, address, code):
        self.jobs.put_nowait(
            (
                address,
                "Подтверждение почты",
                f"Код LastVN — {code}. Действует 10 минут. Никому его не сообщайте.",
            )
        )

    def worker(self):
        while True:
            address, subject, body = self.jobs.get()
            try:
                msg = EmailMessage()
                msg["Subject"] = "LastVN · " + subject
                msg["To"] = address
                msg["From"] = self.sender
                msg.set_content(body)
                delivery.deliver(msg, address, self.cfg)
            except Exception:  # noqa: BLE001 - never emit recipient or content
                print("MAIL_DELIVERY_FAILED", file=sys.stderr)
            finally:
                self.jobs.task_done()
                del address, subject, body, msg
