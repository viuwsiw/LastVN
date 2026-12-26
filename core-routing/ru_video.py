"""Read-only RU direct WebSocket counters. No payloads or endpoints in output."""
import json
from pathlib import Path
import re
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ws_direction as tcp

UNIT = "lastvn-direct-ws"
ROOT = Path("/etc/lastvn-direct-ws")


def layout(cfg):
    outs = cfg.get("outbounds", [])
    rules = cfg.get("routing", {}).get("rules", [])
    if (outs == [{"tag":"direct","protocol":"freedom"},{"tag":"block","protocol":"blackhole"}]
            and rules == [{"type":"field","ip":["geoip:private"],"outboundTag":"block"}]
            and not cfg.get("routing", {}).get("balancers")):
        return "DIRECT_DEFAULT"
    return "CUSTOM"


def pid():
    return int(subprocess.check_output(
        ["systemctl","show",UNIT,"-p","MainPID","--value"], timeout=4))


def sample(process, port):
    rows = subprocess.check_output(["ss","-HntieOp"], text=True, timeout=5)
    filtered = []
    for line in rows.splitlines():
        fields = line.split()
        if len(fields) < 5 or fields[0] != "ESTAB":
            continue
        if fields[3].endswith(":"+str(port)) or re.search(r"\bpid="+str(process)+r",",line):
            filtered.append(line)
    return time.monotonic(), tcp.parse("\n".join(filtered)), 0, 0


def main():
    process = pid()
    if not process:
        raise SystemExit("DIRECT_WS_INACTIVE")
    if (ROOT/"role").read_text().strip() != "ru":
        raise SystemExit("NOT_RU_DIRECT")
    port = int((ROOT/"profile.tsv").read_text().split("\t")[1])
    cfg = json.loads((ROOT/"config.json").read_bytes())
    inbound, = cfg["inbounds"]
    backend = inbound["port"]
    if inbound["streamSettings"]["network"] != "ws" or backend == port:
        raise SystemExit("OTHER_LAYOUT")
    tcp.PORTS = {port:"tls",backend:"ws"}
    print("RU_DIRECT_WS",layout(cfg),"disk config | ports",port,backend)
    print("30s: play video now | TCP Mbps: WAN_in WS_out TLS_all_ACK TLS_all_reTX | WS_queue_KiB",flush=True)
    old = sample(process, port)
    for i in range(1,11):
        time.sleep(3)
        new = sample(process, port)
        if pid() != process:
            raise SystemExit("DIRECT_WS_CHANGED")
        row = tcp.diff(old,new)
        print(i, *(round(row[g,k],2) for g,k in
            [("wan","bytes_received"),("ws","bytes_acked"),("tls","bytes_acked"),
             ("tls","bytes_retrans"),("ws","sendq")]),flush=True)
        old = new
    print("END_RU_VIDEO")


if __name__ == "__main__":
    main()
