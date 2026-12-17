"""Finite DE listener/transport observation. No client addresses or bodies in output."""
from collections import Counter
import re
import shutil
import subprocess as sp
import time
from threading import Thread

WEB = '83.141.87.71'
VPN = '92.243.74.67'
PORTS = '( sport = :443 or sport = :19443 or sport = :29444 )'


def listeners():
    result = []
    for line in sp.check_output(['ss','-Hlnpt',PORTS],text=True).splitlines():
        local = line.split()[3]
        if local in (WEB+':443',VPN+':443','127.0.0.1:29444','*:443','0.0.0.0:443',
                     '[::]:443','*:19443','0.0.0.0:19443',WEB+':19443'):
            result.append(local+'='+next((p for p in ('nginx','haproxy','xray') if '"'+p+'"' in line),'?'))
    return result


def sockets():
    result = Counter()
    for line in sp.check_output(['ss','-HntiaO',PORTS],text=True,timeout=3).splitlines():
        parts = line.split()
        if len(parts)<5 or parts[0] in ('LISTEN','TIME-WAIT'):
            continue
        local = parts[3].removeprefix('[::ffff:').replace(']:',':')
        if local not in (WEB+':443', WEB+':19443','127.0.0.1:29444','127.0.0.1:19443'):
            continue
        port = local.split(':')[-1]
        fields = dict(re.findall(r'(bytes_received|bytes_sent|bytes_acked):(\d+)',line))
        result[port+'-'+parts[0]] += 1
        for key,val in fields.items():
            result[port+'-'+key] += int(val)
    return result


def packets(lines):
    counts = Counter()
    for line in lines:
        match = re.search(r' IP (\S+) > (\S+): Flags \[([^]]+)\]',line)
        if not match:
            continue
        src,dst,flags = match.groups()
        outgoing = src.startswith(WEB+'.')
        port = (src if outgoing else dst).rsplit('.',1)[-1]
        kind = 'RST' if 'R' in flags else 'SYN' if 'S' in flags else 'DATA' if re.search(r'length [1-9]',line) else 'ACK/FIN'
        counts[port+('-out-' if outgoing else '-in-')+kind] += 1
    return counts


def report(c):
    return ' '.join(f'{k}={v}' for k,v in sorted(c.items())) or 'none'


def phase(seconds=15):
    capture = None
    if shutil.which('tcpdump'):
        capture = sp.Popen(['timeout',str(seconds),'tcpdump','-p','-nn','-l','-i','net0',
                            '-s','96','-c','6000',f'ip and tcp and ((dst host {WEB} and (dst port 443 or dst port 19443)) or (src host {WEB} and (src port 443 or src port 19443)))'],
                           stdout=sp.PIPE,stderr=sp.DEVNULL,text=True)
        counts = Counter()
        reader = Thread(target=lambda: counts.update(packets(capture.stdout)),daemon=True)
        reader.start()
    peak = Counter()
    end = time.monotonic()+seconds
    try:
        while time.monotonic()<end:
            peak |= sockets()
            time.sleep(.25)
    finally:
        if capture:
            capture.wait(timeout=5)
            reader.join(timeout=2)
            capture.stdout.close()
            if capture.returncode in (0,124) and not reader.is_alive():
                print('net0 sampled',report(counts))
            else:
                print('net0 capture unavailable')
        else:
            print('tcpdump absent, socket samples only')
    print('socket peaks',report(peak),flush=True)


if __name__ == '__main__':
    print('LISTEN',*listeners(),flush=True)
    for prompt in ('VPN OFF: open https://lastvn.ru/','VPN OFF: open https://lastvn.ru:19443/',
                   'VPN ON (DE): open https://lastvn.ru/'):
        input('Press Enter THEN '+prompt+' (15s) ')
        phase()
    print('END_WEB_PATH')
