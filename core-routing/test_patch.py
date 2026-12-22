import ast
import unittest
from duplex_patch import patch


class Versions(unittest.TestCase):
    def setUp(self):
        self.src="""class Meter:
    async def connection(self, reader, writer):
        tasks = [asyncio.create_task(self.download(remote_reader,writer)),asyncio.create_task(self.upload(reader,remote_writer))]
        done, _ = await asyncio.wait(tasks,return_when=asyncio.FIRST_COMPLETED)
        if tasks[0] not in done: await tasks[0]
"""

    def test_both_versions(self):
        for upload in ('self.upload','copy_upload'):
            new=patch(self.src.replace('self.upload',upload))
            self.assertEqual(patch(new),new)
            self.assertIn(upload+'(UploadReader(), remote_writer)',ast.unparse(ast.parse(new)))
            self.assertIn('remote_reader.at_eof()',new)

    def test_refuse(self):
        for src in (self.src.replace('tasks[0]','tasks[1]'),self.src.replace('self.upload','other')):
            with self.assertRaises(ValueError):
                patch(src)
