"""Limit one paced read without replacing the installed quota or persistence code."""
import ast
import hashlib
from pathlib import Path
import sys


def method(source):
    cls, = [n for n in ast.parse(source).body if isinstance(n,ast.ClassDef) and n.name=='Meter']
    loop, = [n for n in cls.body if isinstance(n,ast.AsyncFunctionDef) and n.name=='download']
    return ast.get_source_segment(source,loop), loop


def patch(source):
    old,node = method(source)
    template = (Path(__file__).resolve().parents[1]/'lastos-limits.py').read_text()
    if old == method(template)[0]:
        return source
    if 'await asyncio.wait([tasks[1]], timeout=120)' not in source:
        raise ValueError('Duplex update required first')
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
    if size.startswith('min(') and bound in size:
        return source
    # Legacy installations select the chunk size conditionally. Keep the
    # condition intact and cap only its bounded integer result.
    legacy = (isinstance(arg,ast.IfExp)
              and all(isinstance(branch,ast.Constant) and type(branch.value) is int
                      and branch.value in (65536,262144) for branch in (arg.body,arg.orelse)))
    if not (legacy or isinstance(arg,ast.Constant) and type(arg.value) is int and 4096 <= arg.value <= 262144
            or size=='131072 if not self.rate or self.rate >= 37500000 else 65536'):
        raise ValueError('Unexpected read size')
    if arg.lineno!=arg.end_lineno:
        raise ValueError('Multiline read size')
    lines = source.splitlines(keepends=True)
    line = lines[arg.lineno-1].encode()
    replacement = f'min(({size}), {bound}) if self.rate else ({size})'
    lines[arg.lineno-1] = (line[:arg.col_offset]+replacement.encode()+line[arg.end_col_offset:]).decode()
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
