#!/usr/bin/env python3
"""Update LastOS presentation and remove subscription User-Agent logging."""
import fcntl
import os
import re
import subprocess
import tempfile
from pathlib import Path

BIN = Path("/usr/local/sbin")
CONF = Path("/etc/nginx/conf.d")
OLD_LOG = "access_log /var/log/nginx/lastos-subscriptions.log lastos_subscription if=$lastos_log_subscription;"


def section(text, start, end, replacement=""):
    first = text.index(start)
    return text[:first] + replacement + text[text.index(end, first + len(start)):]


def admin(text):
    if "def observed_agents()" not in text:
        return text
    text = section(text, "UA_MAP =", "VNC_PROFILE =")
    text = section(text, "def log_directive()", "def run(")
    text = section(text, "def write_nick_map(", "def reload_nginx(")
    text = text.replace("def install():\n    users = records()", "def install():")
    text = text.replace('if log_directive() not in config:', 'if marker + "\\n        access_log off;" not in config:')
    text = text.replace('marker + "\\n        " + log_directive()', 'marker + "\\n        access_log off;"')
    text = section(text, '        NGINX / "00-lastos-ua.conf":', '        WEB / "index.html"')
    text = text.replace('f"        {log_directive()}\\n"', '"        access_log off;\\n"')
    text = section(text, '    UA_LOG.parent.mkdir', '        for path, content in changes.items()', '    previous = snapshot(changes)\n    try:\n')
    text = section(text, '    if UA_MAP.exists():', '    if reactivate:')
    text = text.replace('log_directive() in WS_NGINX.read_text()', '"location ^~ /sub/ {" in WS_NGINX.read_text()')
    text = text.replace('log_directive() not in WS_NGINX.read_text()', '"location ^~ /sub/ {" not in WS_NGINX.read_text()')
    text = text.replace('snapshot([*changed, UA_MAP])','snapshot(changed)')
    text = section(text, '            if UA_MAP.exists():', '            for service in units:', '            if any(path.parent == NGINX for path in changed):\n                reload_nginx()\n')
    text = section(text, '            if UA_MAP.exists():', '            for service in units:', '            if any(path.parent == NGINX for path in changed):\n                reload_nginx()\n')
    text = section(text, 'def observed_agents():', 'def main():')
    text = section(text, '        elif args == ["agents"]:', '        elif args == ["ws-link"]:')
    return text.replace('ws-link, agents, rotate', 'ws-link, rotate').replace('quote("LastVN | VLESS + Reality",', 'quote("LastVN | VLESS + Reality ⚡",').replace('#LastVN%20%7C%20WS"', '#LastVN%20%7C%20WS%20' + '%E2%9A%A1'*3 + '"')


PIXELS = '''def draw_qr_pixels(matrices):
    """Draw square modules in the active Linux VNC framebuffer below the labels."""
    import fcntl
    import mmap
    import struct
    try:
        tty = os.ttyname(0)
        if not tty.startswith("/dev/tty") or not tty[8:].isdigit():
            return False
        if Path("/sys/class/tty/tty0/active").read_text().strip() != Path(tty).name:
            return False
        with open("/dev/fb0", "r+b", buffering=0) as device:
            info = fcntl.ioctl(device, 0x4600, bytes(160))  # FBIOGET_VSCREENINFO
            w, h, _, _, xoff, yoff, bits, gray = struct.unpack_from("=8I", info)
            if gray or bits not in (16, 24, 32):
                return False
            stride = int(Path("/sys/class/graphics/fb0/stride").read_text())
            cell = bits // 8
            if (xoff + w) * cell > stride:
                return False
            rgb = [struct.unpack_from("=3I", info, offset) for offset in (32, 44, 56)]
            white = sum(((1 << length) - 1) << start for start, length, _ in rgb).to_bytes(cell, sys.byteorder)
            black = bytes(cell)
            scale = min((w // 2 - 8) // max(map(len, matrices)), (h - 80) // max(map(len, matrices)))
            if scale < 2:
                return False
            with mmap.mmap(device.fileno(), stride * (yoff+h), access=mmap.ACCESS_WRITE) as pixels:
                for index, matrix in enumerate(matrices):
                    left = xoff + index * (w//2) + (w//2 - len(matrix)*scale)//2
                    top = yoff + (h - len(matrix)*scale)//2
                    for y, row in enumerate(matrix):
                        line = b"".join((black if dark else white)*scale for dark in row)
                        start = (top + y*scale)*stride + left*cell
                        for dy in range(scale):
                            offset = start + dy*stride
                            pixels[offset:offset+len(line)] = line
        return True
    except (OSError, ValueError, OverflowError):
        return False


'''


QR_METHOD = '''    def show_credentials(self, title, output):
        urls = [next((line.strip() for line in output.splitlines() if line.strip().startswith(prefix)), "")
                for prefix in ("https://", "vless://")]
        if not all(urls):
            return self.show_output(title, output)
        try:
            import qrcode
            pictures = []
            matrices = []
            for url in urls:
                qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_L, border=4)
                qr.add_data(url)
                matrix = qr.get_matrix()
                width = len(matrix)
                matrices.append(matrix)
                matrix = matrix + [[False] * width]
                pictures.append(["".join(" ▀▄█"[a + 2*b] for a, b in zip(top, bottom))
                                 for top, bottom in zip(matrix[::2], matrix[1::2])])
        except (ImportError, ValueError):
            return self.show_output(title, output)
        labels = ("Подписка", "Ключ VLESS")
        index = 0
        self.screen.timeout(-1)
        try:
            while True:
                h, w = self.screen.getmaxyx()
                self.screen.erase()
                both = sum(len(pic[0]) for pic in pictures) + 5 <= w and max(map(len, pictures)) + 2 <= h
                if not both:
                    self.put(0, 1, labels[0])
                    self.put(0, w//2 + 1, labels[1])
                    self.put(h-1, 0, "T Ссылки   Esc Назад")
                    self.screen.refresh()
                    both_pixels = draw_qr_pixels(matrices)
                    if not both_pixels:
                        self.screen.erase()
                else:
                    both_pixels = False
                column = 1
                for i in (() if both_pixels else (0, 1) if both else (index,)):
                    picture = pictures[i]
                    self.put(0, column, labels[i])
                    if len(picture) + 2 <= h and len(picture[0]) + column < w:
                        for row, line in enumerate(picture, 1):
                            self.put(row, column, line, self.colors.get("qr", curses.A_REVERSE))
                    else:
                        self.put(2, 1, f"Нужно терминальных ячеек: {len(picture[0])+2} × {len(picture)+2}")
                    column += len(picture[0]) + 2
                if not both_pixels:
                    self.put(h-1, 0, "Tab Другой QR   T Ссылки   Esc Назад")
                self.screen.refresh()
                key = self.screen.getch()
                if both_pixels:
                    self.screen.clearok(True)
                if key in (27, ord("q"), ord("Q")):
                    return
                if key == 9:
                    index = 1 - index
                if key in (ord("t"), ord("T")):
                    self.show_output(title, output)
                    self.screen.timeout(-1)
        finally:
            self.screen.timeout(500)

'''


def console(text):
    if 'def show_credentials(' in text:
        return text
    text = section(text, '        if key in (ord("a"), ord("A")):\n            _, output = command(ADMIN, "agents")', '            _, output = command(ADMIN, "ws-link")', '        if key in (ord("w"), ord("W")):\n')
    text = text.replace('        self.put(10, 2, "A  User-Agent запросов подписок")\n', '')
    text = text.replace('SERVICES = (', PIXELS + 'SERVICES = (', 1)
    text = text.replace('    def show_output(', QR_METHOD + '    def show_output(')
    text = text.replace('            self.colors = {"title":', '            curses.init_pair(4, curses.COLOR_BLACK, curses.COLOR_WHITE)\n            self.colors = {"qr": curses.color_pair(4), "title":')
    for title in ('f"Ключ · {name}"', '"Результат создания пользователя"', 'f"{prompt} · {name}"'):
        text = text.replace('self.show_output('+title, 'self.show_credentials('+title)
    return text


BRANDING = '''def channel_name(label):
    label = label.rstrip(" ⚡")
    name = label.rsplit("|", 1)[-1].strip().casefold()
    return label + (" ⚡⚡⚡" if name == "vision" else " ⚡")


def channel_link(link):
    if not link.startswith("vless://"):
        return link
    base, _, name = link.partition("#")
    return base + "#" + quote(channel_name(unquote(name)), safe="")


'''


def subscriptions(text):
    if "def channel_name(" in text or "def label_direct(" in text:
        return text
    text = text.replace('from urllib.parse import parse_qs,', 'from urllib.parse import unquote, parse_qs,')
    text = text.replace('def branded_profile(', BRANDING + 'def branded_profile(')
    text = text.replace('"\\n".join(renamed)', '"\\n".join(map(channel_link, renamed))')
    # JSON endpoints include profiles installed by optional transport extensions.
    text = text.replace('        self.send_response(status)', '''        if status == 200 and content_type == "application/json":
            profile = json.loads(body)
            if isinstance(profile, dict) and isinstance(profile.get("remarks"), str):
                profile["remarks"] = channel_name(profile["remarks"])
                body = json.dumps(profile, ensure_ascii=False).encode()
        self.send_response(status)''')
    text = re.sub(r'^SUBSCRIPTION_APP = .*\n', '', text, flags=re.M)
    text = text.replace(', Sec-Fetch-Mode, User-Agent', ', Sec-Fetch-Mode')
    text = re.sub(r'^        app_request = SUBSCRIPTION_APP.*\n', '', text, flags=re.M)
    text = text.replace('not manually and not app_request and accept_html and navigation', 'not manually and accept_html and navigation')
    return text.replace('if app_request and not split:', 'if not manually and not split:')


def speed(text):
    return re.sub(r' ua="\\?\$http_user_agent"', '', text)


def manager(text):
    text = speed(text)
    text = text.replace('$(urlencode "$extra")" "$(urlencode "$TITLE")"', '$(urlencode "$extra")" "$(urlencode "LastVN | VLESS + Reality ⚡")"')
    return text.replace('($title + " ⚡ split")', '("LastVN | Split ⚡")')


def site(text):
    text = speed(text.replace(OLD_LOG, 'access_log off;'))
    # Suppress the default inherited combined access log on LastVN virtual hosts.
    return re.sub(r'(?m)^(\s*server\s*\{)[ \t]*\n(?![^{}]*?^\s*access_log\s)', r'\1\n    access_log off;\n', text)


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def write(path, data, stat):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        tmp = Path(stream.name)
    try:
        tmp.write_bytes(data)
        os.chown(tmp, stat.st_uid, stat.st_gid)
        tmp.chmod(stat.st_mode & 0o7777)
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def install():
    changes = {}
    for name, transform in (("lastos-admin", admin), ("lastos", console), ("lastos-subscriptions", subscriptions), ("lastvn", manager)):
        path = BIN / name
        data = transform(path.read_text())
        if name == "lastvn":
            run("bash", "-n", input=data, text=True)
        else:
            compile(data, str(path), "exec")
        changes[path] = data.encode()
    for path in CONF.glob("lastvn*.conf"):
        changes[path] = site(path.read_text()).encode()
    ua = CONF / "00-lastos-ua.conf"
    if ua.exists():
        changes[ua] = b"# LastVN subscription access logging disabled.\n"
    if subprocess.run(["/usr/bin/python3", "-c", "import qrcode"], capture_output=True).returncode:
        run("apt-get", "update", "-qq")
        run("apt-get", "install", "-y", "--no-install-recommends", "python3-qrcode")
    before = {}
    try:
        for path, content in changes.items():
            old = path.read_bytes()
            if old != content:
                before[path] = old, path.stat()
                write(path, content, before[path][1])
        run("nginx", "-t")
        if any(path.parent == CONF for path in before):
            run("systemctl", "reload", "nginx")
        if BIN / "lastos-subscriptions" in before:
            run("systemctl", "restart", "lastvn-subscription")
        run("systemctl", "is-active", "--quiet", "lastvn-subscription")
    except BaseException:
        for path, (old, stat) in before.items():
            write(path, old, stat)
        if before:
            subprocess.run(["systemctl", "reload", "nginx"])
            subprocess.run(["systemctl", "restart", "lastvn-subscription"])
        raise
    print("LastVN console OK")


if __name__ == "__main__":
    if os.geteuid():
        raise SystemExit("Run as root")
    with open("/run/lock/lastos-admin.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        install()
