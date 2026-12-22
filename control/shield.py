"""Gateway-only resource limits. No network identifiers written to disk."""

import ipaddress
import json
import os
import socket
import socketserver
import tempfile
import threading
import time
from collections import OrderedDict
from pathlib import Path


class Budget:
    def __init__(self, burst, rate, capacity=4096):
        self.burst = burst
        self.rate = rate
        self.capacity = capacity
        self.entries = OrderedDict()

    def take(self, key, now):
        tokens, last = self.entries.get(key, (self.burst, now))
        tokens = min(self.burst, tokens + max(0, now - last) * self.rate)
        allowed = tokens >= 1
        self.entries[key] = (tokens - int(allowed), now)
        self.entries.move_to_end(key)
        if len(self.entries) > self.capacity:
            self.entries.popitem(last=False)
        return allowed


DEFAULTS = {
    "client_burst": 30,
    "client_rate": 5,
    "total_burst": 120,
    "total_rate": 40,
    "crypto_burst": 8,
    "crypto_rate": 1,
    "crypto_total_burst": 24,
    "crypto_total_rate": 6,
}


def read_policy(path):
    if path.is_symlink() or path.stat().st_size > 2048:
        raise ValueError("Invalid policy")
    data = json.loads(path.read_bytes())
    if not isinstance(data, dict) or data.keys() != DEFAULTS.keys():
        raise ValueError("Invalid fields")
    if any(
        type(n) is not int or not 1 <= n <= DEFAULTS[k] * 4 for k, n in data.items()
    ):
        raise ValueError("Invalid bounds")
    for suffix in ("burst", "rate"):
        if not (
            data["crypto_" + suffix]
            <= data["client_" + suffix]
            <= data["total_" + suffix]
            and data["crypto_" + suffix]
            <= data["crypto_total_" + suffix]
            <= data["total_" + suffix]
        ):
            raise ValueError("Inconsistent limits")
    return data


def policy(channel):
    if not os.environ.get("LASTVN_SHIELD_CONFIG"):
        return DEFAULTS
    path = Path(os.environ["LASTVN_SHIELD_CONFIG"]) / (channel + ".json")
    cache = Path(os.environ["STATE_DIRECTORY"]) / "verified.json"
    try:
        limits = read_policy(path)
    except (ValueError, OSError, RecursionError):
        if path.exists() or cache.exists():
            print("SHIELD_FALLBACK", flush=True)
        try:
            return read_policy(cache)
        except (ValueError, OSError, RecursionError):
            return DEFAULTS
    with tempfile.NamedTemporaryFile(dir=cache.parent, delete=False) as out:
        out.write(json.dumps(limits).encode())
        out.flush()
        os.fsync(out.fileno())
        os.replace(out.name, cache)
    return limits


class Shield:
    def __init__(self, clock=time.monotonic, limits=None):
        cfg = limits or DEFAULTS
        self.clock = clock
        self.lock = threading.Lock()
        self.network = Budget(cfg["client_burst"], cfg["client_rate"])
        self.total = Budget(cfg["total_burst"], cfg["total_rate"], 1)
        self.expensive = Budget(cfg["crypto_burst"], cfg["crypto_rate"])
        self.crypto = Budget(cfg["crypto_total_burst"], cfg["crypto_total_rate"], 1)

    def allow(self, peer, *, crypto=False):
        ip = ipaddress.ip_address(peer)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        key = (ip.version, int(ip) if ip.version == 4 else int(ip) >> 64)
        local, shared = (
            (self.expensive, self.crypto) if crypto else (self.network, self.total)
        )
        with self.lock:
            now = self.clock()
            return local.take(key, now) and shared.take(None, now)


class Heartbeat:
    def __init__(self):
        address = os.environ.get("NOTIFY_SOCKET", "")
        self.address = "\0" + address[1:] if address.startswith("@") else address
        self.due = 0

    def pulse(self):
        now = time.monotonic()
        if not self.address or now < self.due:
            return
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.settimeout(1)
            sock.sendto(b"WATCHDOG=1", self.address)
        self.due = now + 10


class GatewayServer(socketserver.ThreadingUnixStreamServer):
    request_queue_size = 32
    daemon_threads = True

    def __init__(self, path, handler, channel):
        self.channel = channel
        self.shield = Shield(limits=policy(channel))
        self.slots = threading.BoundedSemaphore(16 if channel == "client" else 8)
        self.heartbeat = Heartbeat()
        super().__init__(path, handler)

    def service_actions(self):
        self.heartbeat.pulse()

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            try:
                request.settimeout(0.05)
                request.sendall(
                    b"HTTP/1.0 503 Busy\r\nCache-Control: no-store\r\nRetry-After: 2\r\nContent-Length: 0\r\n\r\n"
                )
            except OSError:
                pass
            finally:
                self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()
