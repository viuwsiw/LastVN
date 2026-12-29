#!/bin/bash
set -euo pipefail
test -f /etc/lastvn-central-de
getent group lastvn-portal >/dev/null
gid=$(getent group lastvn-portal | cut -d: -f3)
uid=62138
if getent passwd "$uid" >/dev/null; then echo 'UID in use'; exit 1; fi
dir=/var/lib/lastvn-redis
test ! -e "$dir"
img=redis@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe
docker image inspect "$img" >/dev/null
install -d -m 0750 -o "$uid" -g "$gid" "$dir"
docker run -d --name lastvn-stats-cache --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges --pids-limit 32 --user "$uid:$gid" \
    --memory 48m --memory-swap 48m --cpus .25 --tmpfs /data:rw,noexec,nosuid,size=1m \
    --log-opt max-size=1m --log-opt max-file=2 \
    --mount "type=bind,src=$dir,dst=/cache" --entrypoint redis-server "$img" \
    --port 0 --unixsocket /cache/stats.sock --unixsocketperm 660 \
    --save '' --appendonly no --maxmemory 8mb --maxmemory-policy allkeys-lru \
    --maxclients 32 --timeout 5 --databases 1 --acl-pubsub-default resetchannels \
    --user default on nopass resetkeys '~lastvn:stats:v1:*' -@all +get +set +ping
sleep 1
docker exec lastvn-stats-cache redis-cli -s /cache/stats.sock ping | grep -Fx PONG
stat -c '%u %g %a %F' "$dir/stats.sock"
