"""One local DE mail readiness check. No message, recipient or secret output."""

import json
import os
import smtplib
import socket
import ssl
import sys
from pathlib import Path

HOST = "smtp.yandex.ru"


def check(cfg):
    if not isinstance(cfg, dict):
        return "MAIL_CONFIG_INVALID"
    if "postbox" in cfg:
        return "POSTBOX_ACTIVE_SMTP_NOT_USED"
    if not all(
        isinstance(cfg.get(k), str) and cfg[k].strip() for k in ("mail", "password")
    ):
        return "MAIL_CONFIG_INCOMPLETE"
    ip = os.environ.get("LASTVN_WEB_IPV4")
    src = (ip,0) if ip else None
    host = cfg.get("smtp_host", HOST)
    ctx = ssl.create_default_context()
    for port in (465, 587):
        server = None
        stage = "CONNECT"
        try:
            if port == 465:
                server = smtplib.SMTP_SSL(host, port, source_address=src, local_hostname="lastvn.ru", timeout=5, context=ctx)
            else:
                server = smtplib.SMTP(host, port, source_address=src, local_hostname="lastvn.ru", timeout=5)
                stage = "STARTTLS"
                server.starttls(context=ctx)
            stage = "AUTH"
            server.login(cfg["mail"], cfg["password"])
            return f"SMTP_TLS_AUTH_OK {port}"
        except smtplib.SMTPAuthenticationError:
            return f"SMTP_LOGIN_DENIED {port}"
        except (OSError, ValueError) as exc:
            print("SMTP", port, stage, type(exc).__name__)
            if stage == "AUTH" or isinstance(exc, socket.gaierror):
                break
        finally:
            if server is not None:
                server.close()
    return "SMTP_UNAVAILABLE"


def main(*, web=False):
    # Use the running unit's credential, including any active Postbox override.
    path = Path("/run/credentials/lastvn-portal.service/smtp.json")
    try:
        try:
            raw = path.read_bytes()
            print("RUNNING_CREDENTIAL")
        except FileNotFoundError:
            # Some systemd releases expose credentials only inside the service.
            print("DISK_CONFIG_ONLY")
            drop = Path("/etc/systemd/system/lastvn-portal.service.d/90-postbox.conf")
            unit = drop.read_text() if drop.exists() else ""
            config = next((name for name in ("portal-smtp.json","portal-postbox.json")
                           if f"LoadCredential=smtp.json:/etc/lastvn-mail/{name}" in unit.splitlines()), "smtp.json")
            raw = (Path("/etc/lastvn-mail") / config).read_bytes()
        cfg = json.loads(raw)
        result = check(cfg)
        if web and result == "POSTBOX_ACTIVE_SMTP_NOT_USED":
            host = "postbox.cloud.yandex.net"
            with socket.create_connection((host,443), timeout=5, source_address=(os.environ["LASTVN_WEB_IPV4"],0)) as raw:
                with ssl.create_default_context().wrap_socket(raw,server_hostname=host):
                    print("POSTBOX_TLS_OK")
                    return 0
    except (OSError, ValueError, TypeError) as exc:
        result = "MAIL_CHECK_FAILED " + type(exc).__name__
    print(result)
    return 0 if result.startswith("SMTP_TLS_AUTH_OK") else 1


if __name__ == "__main__":
    sys.exit(main())
