"""Patch the local TCP relay only. Preserve installed accounting and policy."""
import ast
import hashlib
from pathlib import Path
import sys
import textwrap

MARK = '# LastVN duplex v2'
TRACK = '''# LastVN duplex v2
progress = [0]
class UploadReader:
    async def read(_, *args):
        data = await reader.read(*args)
        progress[0] += len(data)
        return data
'''
FIN = '''elif tasks[1] not in done and remote_reader.at_eof() and not self.blocked and not (self.quota and self.used >= self.quota):
    writer.write_eof()
    previous = progress[0]
    while not self.blocked and not (self.quota and self.used >= self.quota):
        finished, _ = await asyncio.wait([tasks[1]], timeout=120)
        if finished:
            tasks[1].result()
            break
        if progress[0] == previous:
            break
        previous = progress[0]
'''


def one(items, reason):
    found=list(items)
    if len(found)!=1:
        raise ValueError(reason)
    return found[0]


def patch(source):
    tree=ast.parse(source)
    meter=one((n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=='Meter'),'CLASS')
    conn=one((n for n in meter.body if isinstance(n,ast.AsyncFunctionDef) and n.name=='connection'),'CONNECTION')
    if MARK in source or 'tasks[0].result() is True' in ast.unparse(conn):
        return source
    pair=one((n for n in ast.walk(conn) if isinstance(n,ast.Assign) and
              ast.unparse(n.targets[0])=='tasks' and isinstance(n.value,(ast.List,ast.Tuple))
              and len(n.value.elts)==2),'TASK_PAIR')
    down,up=pair.value.elts
    if ast.unparse(down)!='asyncio.create_task(self.download(remote_reader, writer))':
        raise ValueError('DOWNLOAD_ORDER')
    if ast.unparse(up) not in ('asyncio.create_task(self.upload(reader, remote_writer))',
                               'asyncio.create_task(copy_upload(reader, remote_writer))'):
        raise ValueError('UPLOAD_CALL')
    wait=one((n for n in ast.walk(conn) if isinstance(n,ast.If) and
              ast.unparse(n.test)=='tasks[0] not in done' and not n.orelse and
              len(n.body)==1 and ast.unparse(n.body[0])=='await tasks[0]'),'WAIT_LOGIC')
    if pair.end_lineno>=wait.lineno or pair.col_offset!=wait.col_offset or 'asyncio.FIRST_COMPLETED' not in ast.unparse(conn):
        raise ValueError('WAIT_ORDER')
    lines=source.splitlines(keepends=True)
    arg=up.args[0].args[0]
    line=lines[arg.lineno-1].encode()
    if line[arg.col_offset:arg.end_col_offset]!=b'reader':
        raise ValueError('UPLOAD_READER')
    lines[arg.lineno-1]=(line[:arg.col_offset]+b'UploadReader()'+line[arg.end_col_offset:]).decode()
    indent=' '*pair.col_offset
    lines.insert(wait.end_lineno,textwrap.indent(FIN,indent))
    lines.insert(pair.lineno-1,textwrap.indent(TRACK,indent))
    result=''.join(lines)
    compile(result,'lastos-limits','exec')
    return result


if __name__=='__main__':
    source=Path(sys.argv[1]).read_text()
    try:
        result=patch(source)
    except ValueError as exc:
        print('METER_UNSUPPORTED',exc,hashlib.sha256(source.encode()).hexdigest()[:12])
        sys.exit(2)
    if result==source:
        print('DUPLEX_ALREADY_PATCHED')
        sys.exit(0)
    Path(sys.argv[2]).write_text(result)
