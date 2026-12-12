#!/bin/bash
# Bounded sampling of kernel counters, no packet contents.
set -eu
umask 077
out=$(mktemp -d /var/tmp/lastvn-observe.XXXXXXXX)
echo "$out"
end=$((SECONDS + ${1:-86400}))
while (( SECONDS < end )); do
    {
        date -Is
        cat /run/lastvn-hq/lastvn.prom
        grep '^cpu' /proc/stat
        grep -E 'NET_RX|NET_TX' /proc/softirqs
        cat /proc/net/dev
        grep '^Tcp:' /proc/net/snmp
        ss -tinH | awk '/rtt:/{for(i=1;i<=NF;i++) if($i~/^rtt:/){split(substr($i,5),r,"/"); a+=r[1]; b+=r[2]; n++}}END{if(n)print "sockets",n,"mean_rtt_ms",a/n,"mean_rttvar_ms",b/n}'
    } >> "$out/samples"
    sleep 30
done
gzip "$out/samples"
