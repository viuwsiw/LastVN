"""Upgrade only a recognized download loop. Preserve site-specific account handling."""
import ast
import hashlib
from pathlib import Path
import sys

KNOWN = {
    '5e5922401616afcb66c7db863d363b6d5b60721497ba9b4bc45270097959aa81',
    'ef065c85c54dcd7694073d215987dcea8b8c05115afe4dcc6d6bac8e6c4d70cd',
}


def method(source):
    cls, = [n for n in ast.parse(source).body if isinstance(n,ast.ClassDef) and n.name=='Meter']
    loop, = [n for n in cls.body if isinstance(n,ast.AsyncFunctionDef) and n.name=='download']
    return ast.get_source_segment(source,loop), loop


def patch(source):
    template = (Path(__file__).resolve().parents[1]/'lastos-limits.py').read_text()
    new,_ = method(template)
    old,node = method(source)
    if old == new:
        return source
    if hashlib.sha256(old.encode()).hexdigest() not in KNOWN:
        raise ValueError('Unknown download loop')
    if 'await asyncio.wait([tasks[1]], timeout=120)' not in source:
        raise ValueError('Duplex update required first')
    lines = source.splitlines(keepends=True)
    lines[node.lineno-1:node.end_lineno] = ['    '+new+'\n']
    result = ''.join(lines)
    if 'self.next_send = 0.0' not in result:
        anchor = '        self.policy_changed.set()\n'
        if result.count(anchor)!=1:
            raise ValueError('Unknown rate reset')
        result = result.replace(anchor,'        self.next_send = 0.0\n'+anchor)
    compile(result,'lastos-limits','exec')
    return result


if __name__=='__main__':
    source = Path(sys.argv[1]).read_text()
    updated = patch(source)
    if updated != source:
        Path(sys.argv[2]).write_text(updated)
