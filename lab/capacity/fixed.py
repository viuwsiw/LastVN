"""Keep the lab relay unchanged apart from an exact, verified socket buffer."""
import asyncio
from pathlib import Path
import socket
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ru6'))
import stability


def fixed(udp, mode, role):
    size = {'base': 1, 'both': 2}[mode] * 1048576
    # Linux doubles the requested buffer for socket accounting.
    udp.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, size // 2)
    actual = udp.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
    if actual != size:
        raise RuntimeError(f'{role}: expected {size} got {actual}')
    print(role + '_RCVBUF', mode, actual, flush=True)


if __name__ == '__main__':
    stability.capacity = fixed
    cmd, mode, folder = sys.argv[1:]
    if cmd == 'server':
        stability.server(mode)
    elif cmd == 'client':
        asyncio.run(stability.client(mode, Path(folder)))
    else:
        sys.exit(2)
