"""Run only against the dedicated local Compose project."""
from concurrent.futures import ThreadPoolExecutor
import json
import secrets
import subprocess
import time

name = "lab_" + secrets.token_hex(4)


def compose(*args):
    return subprocess.check_output(["docker", "compose", "-p", "lastvn-dual-lab",
                                    "-f", "compose.yaml", *map(str,args)], timeout=25)


def node(side, action, *args):
    return json.loads(compose("exec","-T",side,"lastos","--lab",action,name,*args))


def wait(side, **expected):
    end = time.monotonic()+15
    while time.monotonic() < end:
        row = node(side,"show")
        if row and expected.items() <= row.items():
            return
        time.sleep(.15)
    raise AssertionError((expected, row))


def configure(side, speed, quota, state="open"):
    row = node("de","set",side,speed,quota,state)
    wait("ru",rev=row["rev"],valid=side=="ru",denied=state!="open",mbps=speed,quota_bytes=quota)
    wait("de",owner=side)


configure("de",0,200000)
assert node("de","flow",10000,5000)["up"]==5000
configure("ru",1,200000)
assert node("de","flow",10,10).get("denied")
r = node("ru","flow",62500,62500)
assert r["down"]==r["up"]==62500 and r["seconds"]>=.49, r
wait("de",downloaded=72500,uploaded=67500)
print("HANDOFF_DUPLEX_OK", r, flush=True)
for state in ("blocked","revoked"):
    configure("ru",0,200000,state)
    assert node("ru","flow",10,10).get("denied")
configure("ru",0,200000)
print("ACCESS_OK", flush=True)
compose("stop","-t","0","sync")
try:
    assert node("ru","flow",1000,2000)["down"]==1000
    node("de","set","de",0,200000,"open")
    wait("ru",valid=False)
    assert node("ru","flow",1,1).get("denied")
    assert node("de","flow",1,1).get("denied")
    compose("restart","ru-db")
finally:
    compose("start","sync")
wait("de",owner="de",downloaded=73500,uploaded=69500)
compose("restart","-t","0","sync")
wait("de",downloaded=73500,uploaded=69500)
print("PARTITION_RESTART_OK", flush=True)
configure("ru",0,200000)
with ThreadPoolExecutor(2) as pool:
    results=list(pool.map(lambda _:node("ru","flow",40000,40000), range(2)))
assert sum(r["down"]+r["up"] for r in results)==57000, results
configure("de",0,200000)
r = node("de","flow",1,1)
assert r["down"]==r["up"]==0
p = node("de","show")
assert p["downloaded"]+p["uploaded"]==200000
print("SHARED_QUOTA_OK",name, p["downloaded"],p["uploaded"])
