"""Measure DE source selection. Change only a verified simple IPv4 default's preferred source."""
import concurrent.futures
import fcntl
import json
import os
from pathlib import Path
import statistics
import subprocess as sp
import sys
import time

VPN = "92.243.74.67"
WEB = "83.141.87.71"
TARGETS = {"one.one.one.one":"1.1.1.1","dns.google":"8.8.8.8"}
SAVE = Path("/run/lastvn-source-before.json")


def ip(*args):
    return json.loads(sp.check_output(["ip","-j","-4",*args],timeout=4))


def default():
    routes=ip("route","show","default")
    return routes[0] if len(routes)==1 else {}


def sources():
    return [ip("route","get",dst)[0].get("prefsrc") for dst in TARGETS.values()]


def sample(src,host,dst,port=443):
    cmd=["curl","-q","-4","--noproxy","*","-s","--head","--max-time","3",
         "--resolve",f"{host}:{port}:{dst}","-o","/dev/null",
         "-w","%{local_ip} %{time_connect} %{time_appconnect} %{http_code}"]
    if src:
        cmd+=["--interface",src]
    p=sp.run(cmd+[f"https://{host}:{port}/"],capture_output=True,text=True,timeout=5)
    if p.returncode:
        return None
    local,tcp,tls,status=p.stdout.split()
    if (src and local!=src) or (host=="lastvn.ru" and status!="200"):
        return None
    return (float(tcp)*1000,float(tls)*1000)


def series(src,host,dst,port,count):
    rows=[]
    for _ in range(count):
        result=sample(src,host,dst,port)
        if result:
            rows.append(result)
        time.sleep(.2)
    if rows:
        print(src or dst,host,port,"ok",len(rows),"/",count,"TCP/TLS_ms",
              *(round(statistics.median(col),2) for col in zip(*rows)),flush=True)
    else:
        print(src or dst,host,port,"NO_RESPONSE",flush=True)
    return rows


def counters():
    result={}
    for name in ("snmp","netstat"):
        lines=Path("/proc/net/"+name).read_text().splitlines()
        for keys,values in zip(lines[::2],lines[1::2]):
            for k,v in zip(keys.split(),values.split()):
                if k in ("OutSegs","RetransSegs","TCPTimeouts","ListenDrops"):
                    result[k]=int(v)
    return result


def eligible(r,src,addresses):
    allowed={"dst","gateway","dev","protocol","prefsrc","flags","metric"}
    return (r.get("dst")=="default" and r.get("gateway") and r.get("dev")
            and not set(r)-allowed and not r.get("flags")
            and r.get("protocol","boot") in ("boot","static")
            and r.get("prefsrc",WEB)==WEB and src==[WEB]*len(TARGETS)
            and {VPN,WEB}<=addresses)


def faster(samples):
    for host in TARGETS:
        a,b=(samples[src,host] for src in (VPN,WEB))
        if len(a)!=5 or len(b)!=5:
            return False
        for index in (0,1):
            x,y=[statistics.median(row[index] for row in group) for group in (a,b)]
            if y-x<max(5,y*.2):
                return False
    return True


def change(before,after):
    if default()!=before:
        raise RuntimeError("Route changed concurrently; stopped")
    args=["ip","-4","route","change","default","via",after["gateway"],"dev",after["dev"],
          "proto",after.get("protocol","boot")]
    for key,flag in (("metric","metric"),("prefsrc","src")):
        if key in after:
            args.extend([flag,str(after[key])])
    sp.run(args,check=True,timeout=4)


def rollback():
    old=json.loads(SAVE.read_text())
    current=default()
    if current!=old:
        change(dict(old,prefsrc=VPN),old)
    if default()!=old:
        raise RuntimeError("Verify route manually")
    SAVE.unlink()
    print("SOURCE_RESTORED")


def apply(old,samples):
    new=dict(old,prefsrc=VPN)
    with SAVE.open("x") as f:
        json.dump(old,f)
    try:
        change(old,new)
        if default()!=new or sources()!=[VPN]*len(TARGETS):
            raise RuntimeError("Unexpected source")
        for host,dst in TARGETS.items():
            rows=series(None,host,dst,443,3)
            baseline=statistics.median(t for _,t in samples[WEB,host])
            if len(rows)!=3 or statistics.median(t for _,t in rows)>=baseline:
                raise RuntimeError("No sustained improvement")
        for addr in (WEB,VPN):
            if not sample(None,"lastvn.ru",addr):
                raise RuntimeError("Local HTTPS failed")
    except BaseException:
        rollback()
        raise
    print("SOURCE_OPTIMIZED_RUNTIME",VPN)


def main(mode):
    if mode=="rollback":
        rollback()
        return
    old,src=default(),sources()
    addresses={a["local"] for d in ip("address","show") if d["ifname"]==old.get("dev")
               for a in d.get("addr_info",[]) if a.get("scope")=="global"}
    print("IPv4 source",src,"interface",old.get("dev"),"both_local",{VPN,WEB}<=addresses,flush=True)
    if not {VPN,WEB}<=addresses:
        sys.exit("NO_CHANGE check interface assignments")
    start=counters()
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        jobs={(s,h):pool.submit(series,s,h,d,443,5) for h,d in TARGETS.items() for s in (VPN,WEB)}
        local=[pool.submit(series,None,"lastvn.ru",s,443,3) for s in (WEB,VPN)]
        samples={key:f.result() for key,f in jobs.items()}
    end=counters()
    print("Host TCP delta",{k:end[k]-v for k,v in start.items()})
    if mode=="check" or not eligible(old,src,addresses) or not faster(samples) or any(len(f.result())!=3 for f in local):
        print("NO_CHANGE")
        return
    apply(old,samples)


if __name__=="__main__":
    if os.geteuid() or not Path("/etc/lastvn-central-de").exists() or sys.argv[1:] not in (["check"],["apply"],["rollback"]):
        sys.exit("DE root: check | apply | rollback")
    os.umask(0o077)
    with open("/run/lock/lastos-admin.lock","a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        main(sys.argv[1])
