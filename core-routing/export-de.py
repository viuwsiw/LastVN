"""Rebuild the private link list from active DE subscriptions without rotating tokens."""
import http.client
import os
from pathlib import Path
import re
import tempfile

HOST = "92-243-74-67.sslip.io"
OUTPUT = Path("/root/lastvn-de-links.tsv")
TOKENS = Path("/usr/local/etc/xray/lastvn.tokens")


def verified_links():
    rows = []
    for line in TOKENS.read_text().splitlines():
        if not line.strip():
            continue
        name, token = line.split()
        if not re.fullmatch("[a-f0-9]{32}", token):
            raise ValueError("Invalid DE token format")
        path = "/sub/" + token
        for accept, marker in (("text/html", "Германия"), ("text/plain", "@92.243.74.67:443?")):
            conn = http.client.HTTPSConnection(HOST, 19443, timeout=8)
            try:
                conn.request("GET", path, headers={"Accept": accept})
                response = conn.getresponse()
                body = response.read().decode()
                if response.status != 200 or marker not in body or "213.108.21.54" in body or "🇳🇱" in body:
                    raise RuntimeError(f"DE subscription check failed: {accept}, HTTP {response.status}")
            finally:
                conn.close()
        rows.append(f"{name}\thttps://{HOST}:19443{path}\n")
    if not rows:
        raise RuntimeError("Empty DE account list")
    return rows


def export():
    rows = verified_links()
    with tempfile.NamedTemporaryFile(dir=OUTPUT.parent, mode="w", delete=False) as tmp:
        tmp.writelines(rows)
    os.replace(tmp.name, OUTPUT)
    print("DE_LINKS_OK", len(rows))


if __name__ == "__main__":
    if not Path("/root/lastvn-de.done").exists() or not Path("/etc/lastvn-central-de").exists():
        raise SystemExit("DE migration incomplete")
    export()
