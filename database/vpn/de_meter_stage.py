"""Build a DE candidate from the installed file. No writes to LastOS or systemd."""
import hashlib
from pathlib import Path
import tempfile

import de_meter_audit as audit
import patch


def candidate(source):
    reference = (patch.ROOT / "lastos-limits.py").read_text()
    if audit.identify(source) != "DUPLEX_STANDARD" or audit.identify(reference) != "FAST_PATH":
        raise ValueError("UNKNOWN_OR_ALREADY_UPDATED")
    old = audit.method(source)
    if source.count(old) != 1:
        raise ValueError("AMBIGUOUS_METER")
    result = source.replace(old, audit.method(reference), 1)
    compile(result, "lastos-limits", "exec")
    if audit.identify(result) != "FAST_PATH":
        raise ValueError("INVALID_RESULT")
    return result


if __name__ == "__main__":
    path = Path("/usr/local/sbin/lastos-limits")
    data = path.read_bytes()
    result = candidate(data.decode())
    patch.verify((patch.ROOT / "lastos-limits.py").read_text())
    folder = Path(tempfile.mkdtemp(prefix="lastvn-meter-stage-", dir="/root"))
    (folder/"lastos-limits.candidate").write_text(result)
    (folder/"source.sha256").write_text(hashlib.sha256(data).hexdigest()+"  "+str(path)+"\n")
    print("CANDIDATE_ONLY", folder, "SERVICE_UNCHANGED")
