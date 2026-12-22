import asyncio
from pathlib import Path
from unittest import TestCase, IsolatedAsyncioTestCase
from unittest.mock import patch
import tempfile
import bridge as b


class Release(TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.base/'test.toml'
        self.key = 'ee'+'af'*16+'example.org'.encode().hex()
        self.path.write_text(f'secret = "{self.key}"\nbind-to = "0.0.0.0:8443"\n')

    def test_exact_key(self):
        data = self.path.read_bytes()
        new = b.tomllib.loads(b.render(self.path))
        self.assertEqual(new['secret'],self.key)
        self.assertTrue(new['proxy-protocol-listener'])
        self.assertEqual(new['bind-to'],f'[{b.D}]:{b.INTERNAL}')
        self.assertTrue(b.link(self.path).endswith('secret='+self.key))
        self.assertEqual(self.path.read_bytes(),data)
        for node in ('de','ru'):
            self.assertNotIn(self.key,b.unit(node))
        self.assertNotIn('mtg.toml',b.unit('ru'))

    def test_short_secret_and_custom(self):
        source = self.path.read_text()
        for bad in [source.replace(self.key,'ac'*16),source+'extra=true\n']:
            self.path.write_text(bad)
            self.assertRaises(RuntimeError,b.render,self.path)

    def test_rollback(self):
        path = self.base/'bridge.service'
        with patch.object(b,'UNIT',path), patch.object(b,'run') as run:
            path.write_text('other')
            self.assertRaises(RuntimeError,b.rollback,'ru')
            run.assert_not_called()
            path.write_text(b.unit('ru'))
            b.rollback('ru')
            self.assertFalse(path.exists())


class Local(IsolatedAsyncioTestCase):
    async def test_duplex(self):
        observed = []
        async def echo(r,w):
            observed.append(await r.readline())
            w.write(await r.readexactly(8192))
            await w.drain()
            w.close()
        async def listen(handler,addr):
            server = await asyncio.start_server(handler,addr,0)
            await self.enterAsyncContext(server)
            return server.sockets[0].getsockname()[1]
        backend = await listen(echo,'::1')
        front = await listen(b.relay,'127.0.0.1')
        with patch.multiple(b,D='::1',R='::1',INTERNAL=backend):
            reader,writer = await asyncio.open_connection('127.0.0.1',front)
            writer.write(b'x'*8192)
            await writer.drain()
            self.assertEqual(await asyncio.wait_for(reader.read(),3),b'x'*8192)
            writer.close()
            await writer.wait_closed()
            self.assertTrue(observed[0].startswith(b'PROXY TCP4 127.0.0.1 '))
