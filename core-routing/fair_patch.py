"""Upgrade the verified legacy loop, or constrain reads in a customized meter."""
import ast
import hashlib
from pathlib import Path
import sys
import textwrap


# Preserve site-specific quota, pacing and accounting code. Bound bytes again
# after the await: the limit may have changed while the socket was idle.
SLICER = """_lv_pending = b""
async def _lv_read(size):
    nonlocal _lv_pending
    if not _lv_pending:
        _lv_pending = await reader.read(size)
    if not self.rate or not _lv_pending:
        data, _lv_pending = _lv_pending, b""
        return data
    limit = max(256, int(self.rate * 0.002))
    if len(_lv_pending) <= limit:
        data, _lv_pending = _lv_pending, b""
        return data
    view = memoryview(_lv_pending)
    _lv_pending = view[limit:]
    return bytes(view[:limit])
"""



def method(source):
    cls, = [n for n in ast.parse(source).body if isinstance(n,ast.ClassDef) and n.name=='Meter']
    loop, = [n for n in cls.body if isinstance(n,ast.AsyncFunctionDef) and n.name=='download']
    return ast.get_source_segment(source,loop), loop


# Older hosts have no shared forward() helper. Keep their standalone method.
LEGACY_DOWNLOAD = '''async def download(self, reader, writer):
        clock = asyncio.get_running_loop().time
        pending = memoryview(b"")
        while True:
            if not pending:
                pending = memoryview(await reader.read(131072))
                if not pending:
                    return True  # Clean EOF only, never on a policy cutoff.
            async with self.lock:
                while True:
                    # Re-evaluate the slice after a live limit change. A bulk
                    # stream may hold the FIFO lock for ~2 ms of paced data.
                    size = max(256, int(self.rate * .002)) if self.rate else len(pending)
                    if self.quota:
                        size = min(size, max(0, self.quota - self.used))
                    allowed = pending[:size]
                    if not allowed or self.blocked:
                        return
                    if not self.rate:
                        break
                    # Share one timeline across streams. Recover timer rounding
                    # but never accumulate more than 2 ms of idle credit.
                    now = clock()
                    start = self.next_send
                    if start < now - 0.002:
                        start = now
                    deadline = start + len(allowed) / self.rate
                    if deadline <= now:
                        self.next_send = deadline
                        break
                    self.policy_changed.clear()
                    try:
                        await asyncio.wait_for(self.policy_changed.wait(), deadline - now)
                    except asyncio.TimeoutError:
                        if self.policy_changed.is_set():
                            continue
                        self.next_send = deadline
                        break
                chunk = allowed
                pending = pending[len(chunk):]
                self.used += len(chunk)
                if self.quota and self.used == self.quota:
                    flush_usage(self.db, (self,))
                writer.write(chunk)
            await writer.drain()
            if self.quota and self.used >= self.quota:
                return'''


def patch(source):
    old,node = method(source)
    template = (Path(__file__).resolve().parents[1]/'lastos-limits.py').read_text()
    if old == method(template)[0] or (
        'pending = memoryview(await reader.read(' in old and
        'pending = pending[len(chunk):]' in old and 'int(self.rate * .002)' in old
    ):
        return source
    if 'await asyncio.wait([tasks[1]], timeout=120)' not in source:
        raise ValueError('Duplex update required first')
    if textwrap.indent(SLICER,' ' * node.body[0].col_offset) in source and 'await _lv_read(' in old:
        return source
    reads = [n for n in ast.walk(node) if isinstance(n,ast.Await)
             and isinstance(n.value,ast.Call) and ast.unparse(n.value.func)=='reader.read']
    locks = [n for n in ast.walk(node) if isinstance(n,ast.AsyncWith)
             and ast.unparse(n.items[0].context_expr)=='self.lock']
    if len(reads)!=1 or len(locks)!=1 or reads[0].lineno>=locks[0].lineno:
        raise ValueError('Unexpected reader or lock')
    body = ast.unparse(locks[0])
    if not all(token in body for token in ('self.rate','self.quota','self.used +=',
                                           'self.blocked','writer.write(', 'self.policy_changed')):
        raise ValueError('Unexpected accounting')
    call = reads[0].value
    if len(call.args)!=1 or call.keywords:
        raise ValueError('Unexpected reader signature')
    arg = call.args[0]
    size = ast.unparse(arg)
    bound = 'max(256, int(self.rate * 0.002))'
    limited = size.startswith('min(') and bound in size
    # Compare executable code independently of comments and read size.
    # dcd520c is the last single-block release. A rate reduction while an
    # unlimited read is outstanding can otherwise monopolize the account.
    call.args = [ast.Constant(0)]
    # The duplex installer on 919dc05 only patches connection(), leaving
    # a bare return on EOF. Normalize that one branch for comparison only.
    for branch in ast.walk(node):
        if (isinstance(branch, ast.If) and ast.unparse(branch.test) == 'not chunk'
                and len(branch.body) == 1 and isinstance(branch.body[0], ast.Return)
                and branch.body[0].value is None):
            branch.body[0].value = ast.Constant(True)
    fingerprint = hashlib.sha256(ast.unparse(node).encode()).hexdigest()
    # 48cac8d predates the shared clock, so initialize it on first use.
    pre_clock = fingerprint == 'acf5c2bd872020bb7709ae133d0c3de247b9cbc07964d643d18cfb61cdc6b46c'
    legacy_loop = pre_clock or fingerprint == (
        '5ecab403d95b4a485eba701ab9ff9b7c5d663ced58fcaeb2f6055dd3ddf6327b')
    if limited:
        if not isinstance(arg,ast.IfExp):
            raise ValueError('Custom read limit')
        original = ast.unparse(arg.orelse)
        expected = f'min(({original}), {bound}) if self.rate else ({original})'
        if ast.dump(arg) != ast.dump(ast.parse(expected,mode="eval").body):
            raise ValueError('Custom read limit')
        arg = arg.orelse
        size = original
    # Legacy installations select the chunk size conditionally. Keep the
    # condition intact and cap only its bounded integer result.
    legacy = (isinstance(arg,ast.IfExp)
              and all(isinstance(branch,ast.Constant) and type(branch.value) is int
                      and branch.value in (65536,262144) for branch in (arg.body,arg.orelse)))
    if not (legacy or isinstance(arg,ast.Constant) and type(arg.value) is int and 4096 <= arg.value <= 262144
            or size=='131072 if not self.rate or self.rate >= 37500000 else 65536'):
        raise ValueError('Unexpected read size')
    if legacy_loop:
        # Keep the host's read policy and SQLite helpers; only the timing
        # and per-lock slices come from the current Meter.download.
        upgraded = LEGACY_DOWNLOAD.replace('reader.read(131072)', f'reader.read({size})')
        if pre_clock:
            upgraded = upgraded.replace('start = self.next_send', "start = getattr(self, 'next_send', 0.0)")
        if source.count(old)!=1:
            raise ValueError('Ambiguous download loop')
        result = source.replace(old,upgraded,1)
        compile(result,'lastos-limits','exec')
        return result
    if call.lineno!=call.end_lineno or '_lv_pending' in old or '_lv_read' in old:
        raise ValueError('Unsupported read expression')
    lines = source.splitlines(keepends=True)
    line = lines[call.lineno-1].encode()
    replacement = f'_lv_read(min(({size}), {bound}) if self.rate else ({size}))'
    lines[call.lineno-1] = (line[:call.col_offset]+replacement.encode()+line[call.end_col_offset:]).decode()
    first = node.body[0]
    lines.insert(first.lineno-1, textwrap.indent(SLICER, ' '*first.col_offset))
    result = ''.join(lines)
    compile(result,'lastos-limits','exec')
    return result


if __name__=='__main__':
    source = Path(sys.argv[1]).read_text()
    try:
        updated = patch(source)
    except (ValueError,SyntaxError) as error:
        print('FAIR_UNSUPPORTED',type(error).__name__,hashlib.sha256(source.encode()).hexdigest()[:12])
        sys.exit(2)
    if updated != source:
        Path(sys.argv[2]).write_text(updated)
