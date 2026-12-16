"""LastVN §3.8. Real Xray, synthetic UDP destinations, loopback-only exits."""

from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
import secrets
from select import select
import socket
import subprocess
import sys
import tempfile
import time

from portal_route import WEB_DIRECT


@contextmanager
def udp_lab(binary):
    sites = json.loads(Path(__file__).with_name("sites.json").read_text())
    destinations = [
        "lastvn.ru",
        "www.lastvn.ru",
        "example.ru",
        "test.lastvn.ru",
        "пример.рф".encode("idna").decode(),
        "192.0.2.1",
        "media.test",
    ]
    with ExitStack() as stack:

        def udp(v6=False, port=0):
            s = stack.enter_context(
                socket.socket(
                    socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_DGRAM
                )
            )
            s.bind(("::1" if v6 else "127.0.0.1", port))
            s.settimeout(2)
            return s

        de = udp(True)
        ru = udp()
        ru_port = ru.getsockname()[1]
        holders = [udp() for _ in destinations]
        targets = dict(zip(destinations, [s.getsockname() for s in holders]))
        cfg = dict(
            log={"loglevel": "none"},
            inbounds=[
                dict(
                    tag=f"udp-{i}",
                    listen="127.0.0.1",
                    port=targets[host][1],
                    protocol="dokodemo-door",
                    settings=dict(address=host, port=443, network="udp"),
                )
                for i, host in enumerate(destinations)
            ],
            outbounds=[
                dict(
                    tag="direct",
                    protocol="freedom",
                    settings=dict(redirect=f"[::1]:{de.getsockname()[1]}"),
                ),
                dict(
                    tag="ru-v4",
                    protocol="freedom",
                    settings=dict(redirect=f"127.0.0.1:{ru_port}"),
                ),
            ],
            routing=dict(
                domainStrategy="AsIs",
                rules=[
                    WEB_DIRECT,
                    dict(domain=sites["DirectSites"], outboundTag="ru-v4"),
                    dict(ip=["192.0.2.1/32"], outboundTag="ru-v4"),
                ],
            ),
        )
        file = stack.enter_context(tempfile.NamedTemporaryFile(suffix=".json"))
        file.write(json.dumps(cfg).encode())
        file.flush()
        for holder in holders:
            holder.close()
        process = subprocess.Popen(
            [binary, "run", "-c", file.name], stdout=subprocess.DEVNULL
        )
        stack.callback(process.wait)
        stack.callback(process.terminate)
        for _ in range(60):
            if process.poll() is not None:
                raise RuntimeError("Xray startup failed")
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                    probe.bind(targets["media.test"])
            except OSError:
                break
            time.sleep(0.05)
        else:
            raise TimeoutError("UDP startup")
        yield targets, de, ru, udp


def run(binary):
    with udp_lab(binary) as (targets, de, ru, udp):
        destinations = list(targets)
        ru_port = ru.getsockname()[1]
        clients = {host: udp() for host in destinations}

        def exchange(host, expected):
            data = secrets.token_bytes(32)
            client = clients[host]
            client.sendto(data, targets[host])
            ready = select([de, ru], [], [], 2)[0]
            assert ready == [expected], (host, ready)
            packet, peer = expected.recvfrom(1024)
            assert packet == data
            expected.sendto(packet, peer)
            assert client.recv(1024) == data

        for host in destinations:
            exchange(
                host, de if host in ("lastvn.ru", "www.lastvn.ru", "media.test") else ru
            )
        print("UDP_WEB_DE RU_SUFFIX IDNA PREFIX OK")
        ru.close()
        for host in destinations[2:6]:
            for client in (clients[host], udp()):
                client.sendto(secrets.token_bytes(32), targets[host])
                assert not select([de, client], [], [], 0.25)[0], host
        ru = udp(port=ru_port)
        exchange("media.test", de)
        for host in destinations[2:6]:
            clients[host] = udp()
            exchange(host, ru)
        print("UDP_RU_DOWN_NO_DE_FALLBACK DE_ALIVE RU_RECOVERED")


if __name__ == "__main__":
    if not __debug__:
        sys.exit("Run without -O")
    run(sys.argv[1])
