#!/bin/bash
set -u
python3 /opt/lastvn-hq/hq.py check
systemctl is-active lastvn-hq
journalctl -u lastvn-hq --no-pager -n 8
tc -s class show dev lo
tc -s qdisc show dev lo
for dev in $( { ip -4 route show default; ip -6 route show default; } | awk '{for(i=1;i<NF;i++) if($i=="dev") print $(i+1)}' | sort -u); do
    ip -s link show "$dev"
    cat /sys/class/net/"$dev"/device/numa_node 2>/dev/null
    for opt in -l -x -k -S; do ethtool "$opt" "$dev" 2>/dev/null; done
    grep . /sys/class/net/"$dev"/queues/*/{rps_cpus,rps_flow_cnt,xps_cpus} 2>/dev/null
    for irq in /sys/class/net/"$dev"/device/msi_irqs/*; do
        grep . "/proc/irq/${irq##*/}/smp_affinity_list" 2>/dev/null
    done
done
nstat -az TcpRetransSegs TcpExtTCPLostRetransmit UdpInErrors
ss -tinH | awk '/rtt:/{for(i=1;i<=NF;i++) if($i~/^rtt:/){split(substr($i,5),r,"/"); a+=r[1]; b+=r[2]; n++}}END{if(n)print "TCP sockets",n,"mean RTT ms",a/n,"mean RTTVAR ms",b/n}'
command -v mpstat >/dev/null && mpstat -P ALL 1 2
command -v sar >/dev/null && sar -n DEV,EDEV 1 2
cat /run/lastvn-hq/lastvn.prom
