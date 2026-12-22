import runpy
import unittest
from pathlib import Path
from grpc_de import rewrite, RULE


class GrpcTest(unittest.TestCase):
    def setUp(self):
        gen=runpy.run_path(str(Path(__file__).resolve().parents[1]/'lastos-subscriptions.py'))['nginx_transports']
        self.new=gen('server {\n    client_max_body_size 4k;\n    location / { return 404; }\n}',dict(path='/socket',grpc='grpc-test'))
        self.old=self.new.replace(RULE,'')

    def test_scoped(self):
        self.assertEqual(self.new.count(RULE),1)
        self.assertEqual(rewrite(self.old,'grpc-test'),self.new)
        self.assertEqual(rewrite(self.new,'grpc-test'),self.new)

    def test_unknown(self):
        for text in [self.old*2,self.old.replace('16202','16203'),self.new.replace('size 0','size 8m')]:
            self.assertRaises(ValueError,rewrite,text,'grpc-test')

    def test_reload_and_restore(self):
        import grpc_de as g
        import tempfile
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            site=root/'site'
            cfg=root/'settings'
            site.write_text(self.old)
            cfg.write_text('{"grpc":"grpc-test"}')
            from contextlib import ExitStack
            with ExitStack() as stack:
                for attr,value in [('SITE',site),('SETTINGS',cfg),('BACK',root/'backup')]:
                    stack.enter_context(patch.object(g,attr,value))
                stack.enter_context(patch.object(g,'preflight',side_effect=site.read_bytes))
                stack.enter_context(patch.object(g,'audit'))
                stack.enter_context(patch.object(g,'reload_site',side_effect=[RuntimeError(),None,None,None]))
                self.assertRaises(RuntimeError,g.main,'apply')
                self.assertEqual(site.read_text(),self.old)
                g.main('apply')
                self.assertEqual(site.read_text(),self.new)
                g.main('rollback')
                self.assertEqual(site.read_text(),self.old)
