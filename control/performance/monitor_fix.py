"""Patch only the audited LastVN one-second collector. No production files written here."""
from pathlib import Path
import hashlib
import subprocess as sp
import tempfile
import json

EXPECTED='04562b6e806be9e9d869c00638bf666215818206c5068720803cd0a2d7fe370f'
METRIC=r'''write_metric() {
  local dir=$1 iface=$2 rx=$3 tx=$4 cpu=$5
  local mem_total=0 avail=0 load retrans=0 connections key val line stamp size
  local -a labels nums
  while read -r key val _; do
    case "$key" in
      MemTotal:) mem_total=$val ;;
      MemAvailable:) avail=$val; break ;;
    esac
  done < /proc/meminfo
  read -r load _ < /proc/loadavg
  while read -r -a labels; do
    read -r -a nums || break
    if [[ ${labels[0]} == Tcp: ]]; then
      local i
      for i in "${!labels[@]}"; do
        if [[ ${labels[i]} == RetransSegs ]]; then retrans=${nums[i]}; break; fi
      done
      break
    fi
  done < /proc/net/snmp
  connections=$(ss -Htn state established 2>/dev/null | wc -l)
  printf -v stamp '%(%FT%T%z)T' -1
  [[ $iface =~ ^[[:alnum:]_.:-]+$ ]] || iface=unknown
  printf '{"ts":"%s:%s","iface":"%s","rx_mbit":%d,"tx_mbit":%d,"cpu_percent":%d,"mem_used_mb":%d,"mem_total_mb":%d,"load":"%s","tcp_retransmits":"%s","established_connections":%d}\n' \
    "${stamp:0:-2}" "${stamp: -2}" "$iface" "$rx" "$tx" "$cpu" "$(((mem_total-avail)/1024))" "$((mem_total/1024))" "$load" "$retrans" "$connections" >> "$dir/metrics.jsonl"
  # Keep the original 50k-sample history. Leave headroom before the next trim.
  size=$(stat -c %s "$dir/metrics.jsonl" 2>/dev/null || echo 0)
  if (( size > 14000000 )); then
    tail -n 50000 "$dir/metrics.jsonl" > "$dir/metrics.jsonl.tmp" && mv "$dir/metrics.jsonl.tmp" "$dir/metrics.jsonl"
  fi
}'''


def build():
    original=Path('lastvn.original').read_bytes()
    assert hashlib.sha256(original).hexdigest()==EXPECTED
    old=original.decode()
    start=old.index('write_metric() {')
    end=old.index('\n}',start)+2
    new=old[:start]+METRIC+old[end:]
    assert new.count('write_metric() {')==1
    sp.run(['bash','-n'],input=new.encode(),check=True)
    with tempfile.TemporaryDirectory() as d:
        path=Path(d)/'metrics.jsonl'
        def sample():
            sp.run(['bash','-eu','-c',METRIC+'\nwrite_metric "$1" net0 31 17 42','check',d],check=True)
        sample()
        row=json.loads(path.read_bytes())
        assert row['rx_mbit']==31 and row['cpu_percent']==42 and row['mem_total_mb']>0
        assert row['tcp_retransmits'].isdigit()
        from datetime import datetime
        assert datetime.fromisoformat(row['ts']).tzinfo
        with open('/var/log/lastvn/metrics.jsonl','rb') as f:
            f.seek(-1024,2)
            ref=json.loads(f.readlines()[-1])
        assert {k:type(v) for k,v in row.items()}=={k:type(v) for k,v in ref.items()}
        path.write_bytes(path.read_bytes()*75000)
        assert path.stat().st_size>14000000
        sample()
        assert sum(1 for _ in path.open())==50000
        ino=path.stat().st_ino
        sample()
        assert path.stat().st_ino==ino
        print('METRIC_SCHEMA_OK TRIM_50000_OK NO_REPEAT_OK')
    Path('lastvn.next').write_text(new)


if __name__=='__main__':
    build()
