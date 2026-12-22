#!/bin/bash
set -eu
systemctl disable --now lastvn-hq.service
python3 /opt/lastvn-hq/hq.py clear
rm -f /etc/systemd/system/lastvn-hq.service
systemctl daemon-reload
rm -f /opt/lastvn-hq/{hq.py,metrics.py,governor.py,observe.sh,diagnose.sh,remove.sh}
rmdir /opt/lastvn-hq || true
echo "HQ_REMOVED policy retained in /etc/lastvn-hq.json"
