#!/bin/bash
set -euo pipefail
export XRAY_ZIP="$(realpath "${1:?pass the local Xray 26.11.9 Linux amd64 zip}")"
cd "$(dirname "$0")"
export FIXTURE="$(mktemp -d)"
export FRESH_PASSWORD="$(openssl rand -hex 32)"
project="lvtrial$(openssl rand -hex 6)"
dc() { docker compose -p "$project" -f rehearsal.yaml "$@"; }
cleanup() {
  dc down -v -t 2
  python3 -c 'import shutil,os; shutil.rmtree(os.environ["FIXTURE"])'
}
trap cleanup EXIT
python3 -E -B - <<'PY'
from pathlib import Path
import os,subprocess,sys,hashlib,zipfile
sys.path.insert(0,'../../database/vpn')
import patch, de_meter_stage
root=Path(os.environ['FIXTURE'])
archive=Path(os.environ['XRAY_ZIP'])
assert hashlib.sha256(archive.read_bytes()).hexdigest()=='b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82'
with zipfile.ZipFile(archive) as z:
    (root/'xray').write_bytes(z.read('xray'))
old=subprocess.check_output(['git','show','15b2463:lastos-limits.py'],text=True)
old=patch.pg('lastos-limits',old)
new=de_meter_stage.candidate(old)
assert new==patch.pg('lastos-limits',Path('../../lastos-limits.py').read_text())
(root/'old.py').write_text(old)
(root/'fast.py').write_text(new)
for f in ['../../database/schema.sql','../../database/vpn/roles.sql','../../database/vpn/vpn_store.py','trial.py']:
    (root/Path(f).name).write_bytes(Path(f).read_bytes())
root.chmod(0o755)
for p in root.iterdir():
    p.chmod(0o755 if p.name=='xray' else 0o644)
PY
dc up -d --wait --no-build --pull never pg
dc run -T --rm --no-deps --pull never trial
