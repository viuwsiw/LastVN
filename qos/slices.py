"""Generate offline systemd candidates only, never touch running services."""

import argparse
from pathlib import Path

WEIGHTS = dict(vpn=10000, control=2000, auth=500, web=300, bot=200, backup=10)
NODES = {
    "DE": {
        "vpn": ("xray", "lastos-limits", "lastvn-front", "nginx", "lastvn-ru6-ws"),
        "control": ("lastvn-hq",),
        "auth": ("lastvn-auth",),
        "web": ("lastvn-gateway@client", "lastvn-gateway@admin", "lastvn-portal"),
        "bot": ("lastvn-poll",),
        "backup": ("lastvn-backup", "lastvn-config-backup"),
    },
    "RU": {"vpn": ("lastvn-ru-relay", "lastvn-direct-ws", "lastvn-ru6-ws", "nginx")},
}


def stage(role, root):
    groups = NODES[role]
    root.mkdir(mode=0o700, exist_ok=False)
    for group, units in groups.items():
        name = f"system-lastvn-{group}.slice"
        policy = f"[Slice]\nCPUWeight={WEIGHTS[group]}\n"
        if group == "backup":
            policy += "IOWeight=10\n"
        (root / name).write_text(policy)
        for unit in units:
            folder = root / (unit + ".service.d")
            folder.mkdir()
            (folder / "60-lastvn-slice.conf").write_text(f"[Service]\nSlice={name}\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("role", choices=NODES)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    stage(args.role, args.output)
