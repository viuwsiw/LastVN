#!/bin/bash
# Prepare an isolated candidate. No production service changes.
set -euo pipefail
umask 077
export PATH=/usr/local/bin:/usr/bin:/bin
unset PYTHONHOME PYTHONPATH
rev=064ca914466ad9054c62a350165ccbf372c713ad
archive=7a18bbd276707aacf3c9acc4df0eaefc0ab5e88f39bb7272df20e8bbf6bca4d9
page=7bdda5b3960abc5a14b99a2d6e04f613bf36eff2ec78bdb69d318f02786f2ed8
role=${1:-DE}
case "$role" in
    DE) checks=(test_scheduled test_config_backup);;
    RU) checks=(test_ru_cache);;
    *) echo "Use DE or RU"; exit 2;;
esac
prepare(){
    python3 -I -c 'import sys,platform; assert platform.machine()=="x86_64" and (3,11)<=sys.version_info[:2]<=(3,14), "Requires amd64 Python 3.11-3.14"'
    python3 -I -m venv --without-pip venv
    curl -q -fsS --retry 2 --max-time 60 https://files.pythonhosted.org/packages/44/3c/d717024885424591d5376220b5e836c2d5293ce2011523c9de23ff7bf068/pip-25.3-py3-none-any.whl -o pip.whl
    echo "9655943313a94722b7774661c21049070f6bbb0a1516bf02f7c8d5d9201514cd  pip.whl" | sha256sum -c -
    curl -q --proto '=https' --proto-redir '=https' -fsSL --retry 2 --max-time 90 "https://codeload.github.com/viuwsiw/LastVN/tar.gz/$rev" -o source.tgz
    echo "$archive  source.tgz" | sha256sum -c -
    if [[ $role == DE ]]; then
        files=("LastVN-$rev/control" "LastVN-$rev/portal" "LastVN-$rev/qos")
    else
        files=("LastVN-$rev/control/"{auth.py,oidc.py,schema.sql,nodes.py,reconcile.py,ru_cache.py,test_ru_cache.py})
    fi
    tar -xzf source.tgz --strip-components=1 --no-same-owner --no-same-permissions "${files[@]}"
    rm source.tgz
    cat > wheels.lock <<'LOCK'
argon2_cffi==25.1.0 --hash=sha256:fdc8b074db390fccb6eb4a3604ae7231f219aa669a2652e0f20e16ba513d5741
argon2_cffi_bindings==26.2.0 --hash=sha256:2d475baecbcb506e40ab1cb05a84c9cc913a8950061a4045fd0ec0eb54aa7fa2
cffi==2.1.1 --hash=sha256:34e261f78cb6ceaaa36f42f2613f4380d94d9c759a9c73c769ee6e0247364632 --hash=sha256:c1453022f490d2459a11819d83ad1d586e9ff65a12ac3e705ffebd46d3685dcf --hash=sha256:a931079504ecc49efed7744c476a5c343a92fabf66dec2db95edb1b2fdc770e2 --hash=sha256:b0431303acaea1089ad4b3e9ce4e6518193def1118d4073ca848635ee4ea2e96
cryptography==51.0.1 --hash=sha256:17805e0fa1d90997b0841d4091e7f96b333af9ad5807f6dfee3ea2e630f5ed54
pycparser==3.12 --hash=sha256:a076f3f489b39b43ed13563a1dafe42447445bec2e294154ec5c57fcdda4c85e
pyjwt==2.15.1 --hash=sha256:42d59d631f7768a1028a64c7ff581a9bf7519804daf91fc5b6c56e30eec5e193
LOCK
    PIP_CONFIG_FILE=/dev/null venv/bin/python -I -c 'import sys,runpy;sys.path.insert(0,"pip.whl");runpy.run_module("pip",run_name="__main__")' --isolated --disable-pip-version-check install -q --no-cache-dir --require-hashes --only-binary=:all: -r wheels.lock
    rm pip.whl
    if [[ $role == DE ]]; then
        venv/bin/python -IB portal/build.py --control
        echo "$page  portal/control.html" | sha256sum -c -
    fi
}
if (( EUID != 0 )); then
    d=$(mktemp -d)
    trap 'rm -rf -- "$d"' EXIT
    cd "$d"
    prepare
    cd control
    ../venv/bin/python -B -m unittest -q "${checks[@]}"
    echo "LOCAL_${role}_STAGE_OK"
    exit
fi
test -d /run/systemd/system
if [[ $role == DE ]]; then
    [[ -f /etc/lastvn-central-de ]] && systemctl is-active --quiet lastvn-portal.service || { echo DE_REQUIRED; exit 1; }
else
    [[ ! -e /etc/lastvn-central-de ]] && systemctl is-active --quiet lastvn-ru-relay.service || { echo RU_REQUIRED; exit 1; }
fi
dest=/opt/lastvn-stage-064ca91-$role
exec 8>/run/lastvn-stage-064ca91.lock
flock -n 8
if [[ -e "$dest" || -L "$dest" ]]; then
    [[ ! -L "$dest" && -f "$dest/.ready" ]] || { echo STAGE_CONFLICT; exit 1; }
    cd "$dest"
    sha256sum --quiet -c .ready
    echo "${role}_STAGE_ALREADY_PRESENT"
    exit
fi
mkdir -m 700 "$dest"
trap 'rm -rf -- "$dest"' EXIT
cd "$dest"
prepare
# Test only the staged code on disposable data without public networking.
chmod -R u=rwX,g=rX,o= "$dest"
chgrp -R nogroup "$dest"
systemd-run --quiet --wait --pipe --collect -p DynamicUser=yes -p SupplementaryGroups=nogroup \
    -p ProtectSystem=strict -p ProtectHome=yes -p PrivateTmp=yes -p PrivateNetwork=yes \
    -p RestrictAddressFamilies=AF_UNIX -p MemoryMax=384M -p CPUQuota=30% -p RuntimeMaxSec=120 \
    -p WorkingDirectory="$dest/control" "$dest/venv/bin/python" -B -m unittest -q "${checks[@]}"
chmod 700 "$dest"
find . -type f ! -name .ready -print0 | sort -z | xargs -0 sha256sum > .ready
trap - EXIT
echo "${role}_STAGE_OK $dest"
if [[ $role == DE && ! -f /var/lib/lastvn-auth/control.db ]]; then
    echo LEGACY_PORTAL_RETAINED
fi
