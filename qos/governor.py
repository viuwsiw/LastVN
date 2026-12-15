"""LastVN §3.12. Advisory pressure levels, no changes to VPN or host limits."""
from collections import Counter
from pathlib import Path
import re
import subprocess
import threading
import time

PROC = Path('/proc')


def ticks():
    return {row[0]: tuple(map(int,row[1:9]))
            for row in map(str.split,(PROC/'stat').read_text().splitlines())
            if row and re.fullmatch('cpu[0-9]+',row[0])}


def pressure(before, after):
    scores = []
    for core in before.keys() & after.keys():
        delta = [a-b for a,b in zip(after[core],before[core])]
        total = sum(delta)
        if len(delta)==8 and total>0 and min(delta)>=0:
            scores.extend((100*(1-sum(delta[3:5])/total),
                           2*100*delta[6]/total, 4*100*delta[7]/total))
    if not scores:
        raise ValueError('No CPU interval')
    mem = dict(re.findall(r'^(MemAvailable|MemTotal):\s+(\d+)',(PROC/'meminfo').read_text(),re.M))
    free = int(mem['MemAvailable'])/int(mem['MemTotal'])
    scores.append(95 if free<.05 else 85 if free<.10 else 65 if free<.20 else 0)
    for name in ('cpu','memory','io'):
        try:
            line = (PROC/'pressure'/name).read_text().splitlines()[0]
            scores.append(float(line.split()[1].split('=')[1])*(2 if name=='cpu' else 4))
        except FileNotFoundError:
            pass
    return min(100,max(scores))


class Governor:
    def __init__(self):
        self.level = 0
        self.pending = None
        self.since = 0
        self.changed = float('-inf')

    def update(self, now, score):
        thresholds = (40,60,80,90)
        level = sum(score>=limit for limit in thresholds)
        if level < self.level:
            level = sum(score>=limit-5 for limit in thresholds)
        if level == self.level:
            self.pending = None
        elif level != self.pending:
            self.pending, self.since = level, now
        elif now-self.since >= (6 if level>self.level else 30) and now-self.changed>=10:
            self.level, self.changed, self.pending = level, now, None
        return self.level


def connections():
    # Only loopback endpoints for the LastOS meters. Retain counts, no tuples.
    text = subprocess.check_output(['ss','-Hnt','state','established','src','127.0.0.1'],
                                   text=True,timeout=3)
    return Counter(row[2] for row in map(str.split,text.splitlines()) if len(row)>=4)


class Worker:
    def __init__(self):
        self.policy = Governor()
        self.network = (0,0)
        self.snapshot = None
        self.previous = {}
        self.next_scan = 0
        self.last_signal = None

    def step(self, now):
        current = ticks()
        before, self.previous = self.previous, current
        if before:
            stamp, net = self.network
            score = max(pressure(before,current),net if now-stamp<=15 else 0)
            self.policy.update(now,score)
            self.last_signal = now
        if now>=self.next_scan:
            self.next_scan = now+(3,3,6,12,15)[self.policy.level]
            try:
                self.snapshot = now, connections()
            except (OSError,subprocess.SubprocessError):
                # Expire the previous count independently of pressure decisions.
                pass

    def run(self):
        while True:
            try:
                self.step(time.monotonic())
            except (OSError,ValueError,KeyError,IndexError,ZeroDivisionError,subprocess.SubprocessError):
                self.policy.pending = None
            time.sleep(3)

    def start(self):
        threading.Thread(target=self.run,daemon=True,name='hq-analytics').start()

    def counts(self,now):
        snapshot = self.snapshot
        if snapshot and 0<=now-snapshot[0]<=18:
            return snapshot[1]
