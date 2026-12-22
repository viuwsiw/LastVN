"""Reconstruct legacy DE installers from the repository's own releases."""
import subprocess,sys,unittest
from unittest.mock import patch as replace
from pathlib import Path
import patch
sys.path[:0]=[str(patch.ROOT/name) for name in ('portal','qos','core-routing')]
import duplex_patch,live_update,performance,usage_async

class Compatibility(unittest.TestCase):
    def test_variants(self):
        for version in ('48cac8d','919dc05','4ad9463'):
            base=subprocess.check_output(['git','show',version+':lastos-limits.py'],cwd=patch.ROOT).decode()
            original=performance.meter(duplex_patch.patch(base))
            with replace.object(live_update,'fetch',lambda f:(patch.ROOT/'portal'/f).read_text()):
                observed=live_update.meter(original)
            for source in (original,observed):
                with self.subTest(version=version,hook=source==observed):
                    code=usage_async.patch(source.encode()).decode()
                    fingerprint=patch.digest(patch.block(code))
                    with replace.object(patch,'DE_LEGACY',fingerprint):
                        updated=patch.duplex(source)
                        self.assertEqual(updated.count('_lv_domains.count('),source.count('_lv_domains.count('))
                        self.assertEqual(updated.count('_lv_domains.renew()'),source.count('_lv_domains.renew()'))
                        patch.pg('lastos-limits',updated)
                        with self.assertRaisesRegex(ValueError,'CUSTOM_METER'):
                            patch.duplex(source.replace('self.used += len(chunk)','self.used += 1'))
