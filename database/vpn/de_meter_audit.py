"""Read-only DE inspection. Never imports the installed service or prints account data."""
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time

KNOWN = {
    "1d99969a5b3dab876140be086e0ce7726ce16abfb0d9f7ab21b7cacea9f9bb52": "DUPLEX_STANDARD",
    "371a2f80bcd41802b8115d4c8e92550b3331c25f103b5ce70c48cef7c1e7e0fe": "FAST_PATH",
    # Same Meter.forward with idle pacing credit bounded to a single 2 ms slice.
    "2a196155c598a4327b8bc8769abf18d6aa38a79ef8abd009950e01670101088d": "FAST_PATH",
}


def method(source):
    cls, = [c for c in ast.parse(source).body if isinstance(c,ast.ClassDef) and c.name=="Meter"]
    fn, = [f for f in cls.body if isinstance(f,ast.AsyncFunctionDef) and f.name=="forward"]
    return "".join(source.splitlines(True)[fn.lineno-1:fn.end_lineno])


def identify(source):
    try:
        fingerprint = hashlib.sha256(method(source).encode()).hexdigest()
    except (ValueError,SyntaxError):
        return "UNKNOWN"
    return KNOWN.get(fingerprint, "CUSTOM_"+fingerprint[:16])


def sample(pid):
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")",1)[1].split()
    return int(fields[19]), (int(fields[11])+int(fields[12]))/os.sysconf("SC_CLK_TCK")


def hq(ports):
    path = Path("/run/lastvn-hq/lastvn.prom")
    text = path.read_text()
    age = time.time()-path.stat().st_mtime
    rates = re.findall(r'lastvn_bps\{port="(\d+)",direction="\w+"\} ([\d.]+)',text)
    queues = re.findall(r'lastvn_queue_estimate_ms\{[^}]+\} ([\d.]+)',text)
    return age, sum(float(rate) for port,rate in rates if int(port) in ports)/1e6, max(map(float,queues),default=0)


def main():
    source = Path("/usr/local/sbin/lastos-limits").read_text()
    print("METER_FILE",identify(source),"PG_HOOK", "vpn.boot(db)" in source,
          "ASYNC_SAVE", "asyncio.to_thread(self.commit" in source, flush=True)
    config = json.loads(Path("/etc/lastos-limits.json").read_text())
    ports = {v["port"] for v in config.values() if not any(v.get(k) for k in ("blocked","mbps","quota"))}
    print("UNLIMITED_CONFIG",len(ports),"OF",len(config),flush=True)
    pid = int(subprocess.check_output(["systemctl","show","lastos-limits","-p","MainPID","--value"]))
    if pid <= 0:
        raise SystemExit("METER_INACTIVE")
    started, previous = sample(pid)
    t = time.monotonic()
    cpu, rates, queues = [], [], []
    for _ in range(12):
        time.sleep(1)
        stamp, current = sample(pid)
        now = time.monotonic()
        if stamp != started:
            raise SystemExit("METER_CHANGED")
        cpu.append(100*(current-previous)/(now-t))
        t,previous = now,current
        try:
            age,rate,queue = hq(ports)
            if 0 <= age < 10:
                rates.append(rate)
                queues.append(queue)
        except OSError:
            pass
    print("METER_CPU_ONE_CORE_PCT avg %.1f peak %.1f"%(sum(cpu)/len(cpu),max(cpu)))
    if rates:
        print("HQ_UNLIMITED_SUM_PEAK_Mbps %.1f HQ_ALL_QUEUE_EST_PEAK_ms %.1f"%(max(rates),max(queues)))
    else:
        print("HQ_NO_FRESH_SAMPLE")


if __name__ == "__main__":
    main()
