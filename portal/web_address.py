"""Read-only preflight for an additional IPv4 on the DE host."""
import ipaddress
import json
from pathlib import Path
import subprocess
import sys

VPN = {"92.243.74.67", "193.233.250.22", "213.108.21.54", "87.242.103.201", "46.254.19.83"}


def candidates(interfaces):
    return sorted({a["local"] for dev in interfaces if "UP" in dev.get("flags", [])
                   for a in dev.get("addr_info", []) if a.get("family") == "inet"
                   and a.get("scope") == "global" and a["local"] not in VPN
                   and ipaddress.IPv4Address(a["local"]).is_global})


def verify(ip, port, page):
    origin = "https://lastvn.ru" + ("" if port == 443 else ":19443")
    cmd = ["curl", "-q", "--noproxy", "*", "--resolve", f"lastvn.ru:{port}:{ip}",
           "-fsS", "--max-time", "8", "-w", "%{http_code}"]
    home = subprocess.check_output(cmd+[origin+"/"])
    if home != page+b"200":
        raise ValueError("unexpected page")
    response = subprocess.check_output(cmd+["-H", "Origin: "+origin,
        "-H", "Content-Type: application/json", "-d", '{"op":"status","detail":"auth"}',
        origin+"/account/"])
    if response[-3:] != b"200" or json.loads(response[:-3]).get("auth") is not True:
        raise ValueError("status unavailable")


if __name__ == "__main__":
    if not Path("/etc/lastvn-central-de").is_file():
        sys.exit("DE_REQUIRED")
    ips = candidates(json.loads(subprocess.check_output(["ip","-j","-4","addr","show"])))
    if not ips:
        sys.exit("NO_SEPARATE_IPV4")
    if len(ips) != 1:
        sys.exit("MULTIPLE_ADDRESSES_SELECT_ONE_IN_AEZA")
    page = Path("/opt/lastvn-portal/index.html").read_bytes()
    for port in (443,19443):
        try:
            verify(ips[0],port,page)
        except (ValueError,AttributeError,subprocess.CalledProcessError):
            sys.exit(f"LOCAL_CHECK_FAILED {port} KEEP_DNS")
    print("LOCAL_TLS_API_OK",ips[0],"EXTERNAL_CHECK_REQUIRED BEFORE_DNS")
