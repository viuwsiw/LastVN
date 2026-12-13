"""Allocate loopback source ranges on the second, post-QoS leg of the DE relay."""
import ast
from pathlib import Path
import sys

CODE='''
    # LastVN flow networks v1
    def flow_source(self):
        port = self.flow_port
        if port is None:  # standalone tests without account configuration
            return "127.0.0.1"
        if not 16100 <= port < 17100:
            raise ValueError("Unexpected LastOS port")
        # 127.128.0.0/9, one /19 per meter. Reserve slot 2047 for overflow.
        slot = 2047
        if len(self.flow_busy) < 2047:
            while self.flow_next in self.flow_busy:
                self.flow_next = (self.flow_next+1) % 2047
            slot = self.flow_next
            self.flow_next = (slot+1) % 2047
            self.flow_busy.add(slot)
            asyncio.current_task().add_done_callback(lambda _: self.flow_busy.discard(slot))
        address = (port-16100)*8192 + slot*4 + 1
        return f"127.{128+(address>>16)}.{(address>>8)&255}.{address&255}"

'''
INIT='''        self.flow_port = settings.get("port")
        self.flow_next = 0
        self.flow_busy = set()
'''


def patch(src):
    if '# LastVN flow networks v1' in src:
        return src
    tree=ast.parse(src)
    meter,=[c for c in tree.body if isinstance(c,ast.ClassDef) and c.name=='Meter']
    init,=[n for n in meter.body if getattr(n,'name','')=='__init__']
    if [v.arg for v in init.args.args][:3]!=['self','name','settings']:
        raise ValueError('Unknown meter constructor')
    conn,=[n for n in meter.body if getattr(n,'name','')=='connection']
    call,=[n for n in ast.walk(conn) if isinstance(n,ast.Call) and
           ast.unparse(n.func)=='asyncio.open_connection' and len(n.args)==2 and
           ast.literal_eval(n.args[0])=='127.0.0.1' and ast.unparse(n.args[1])=='GATEWAY_PORT'
           and not n.keywords]
    lines=src.splitlines(True)
    pos=sum(map(len,lines[:call.end_lineno-1]))+call.end_col_offset-1
    if src[pos]!=')':
        raise ValueError('Unknown gateway call')
    lines=(src[:pos]+', local_addr=(self.flow_source(), 0)'+src[pos:]).splitlines(True)
    lines.insert(init.body[0].lineno-1,INIT)
    lines.insert(init.lineno-1,CODE)
    new=''.join(lines)
    compile(new,'meter','exec')
    return new


if __name__=='__main__':
    source=Path(sys.argv[1]).read_text()
    result=patch(source)
    if result!=source:
        Path(sys.argv[2]).write_text(result)
