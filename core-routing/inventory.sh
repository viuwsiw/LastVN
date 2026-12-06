#!/bin/sh
# Read-only inventory. HTTPS probes run directly from this VPS.
set -u
printf 'CPU: '; nproc
if [ -x /usr/local/bin/xray ]; then /usr/local/bin/xray version | head -1; fi
for unit in xray nginx lastos-limits lastvn-ru-relay; do
    printf '%s: ' "$unit"
    systemctl is-active "$unit" || :
done
for family in 4 6; do
    printf 'IPv%s HTTPS: ' "$family"
    curl "-$family" --noproxy '*' -fsS --connect-timeout 4 --max-time 8 -o /dev/null \
        -w '%{http_code}\n' https://one.one.one.one/ || :
done
if command -v wg >/dev/null; then echo 'WireGuard CLI: installed'; else echo 'WireGuard CLI: absent'; fi
