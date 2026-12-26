import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]/"database/vpn"))
import pg_rollout as p


with tempfile.TemporaryDirectory() as tmp:
    p.BACK = Path(tmp)/"backup"
    p.STORE = Path(tmp)/"store"
    p.STORE.write_bytes(p.candidate())
    p.DB = sys.argv[1]
    assert p.docker(p.DB) == (p.DB,750000000,536870912)
    with patch.object(p,"ready"), patch.object(p,"backup",lambda k,v: (Path(tmp)/k).write_bytes(v)):
        p.BACK = Path(tmp)
        p.cpu_change(False)
        p.cpu_change(True)
        p.ready.side_effect = [None, RuntimeError("offline")]
        try:
            p.cpu_change(False)
        except RuntimeError as err:
            assert str(err) == "offline"
        else:
            raise AssertionError("Expected rollback")
        assert p.docker(p.DB) == (p.DB,750000000,536870912)
        print("DOCKER_ROLLBACK_OK")
