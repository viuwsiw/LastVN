"""DE only. Build from the reviewed local manager, preserving admin overrides."""
import hashlib
from pathlib import Path
import runpy

OLD='6b0fea1574dd890d24adee74dae8809910fabbb10458f6bdcc9001753094b920'


def replace_one(src,a,b):
    if src.count(a)!=1:
        raise ValueError('VERSION_MISMATCH')
    return src.replace(a,b)


def build():
    src=Path('manager.original').read_bytes()
    if hashlib.sha256(src).hexdigest()!=OLD:
        raise ValueError('UNREVIEWED_MANAGER')
    text=src.decode()
    text=replace_one(text,"'DE': {'net': (100,100,250,400)","'DE': {'net': (100,100,500,1000)")
    text=replace_one(text,'def __init__(self):\n        self.mode = 1',
        'def __init__(self,node=None):\n        self.node = node\n        self.mode = 1')
    text=replace_one(text,'    def step(self,now,target):', '''    def delay(self,target):
        if target<self.mode:
            return 40
        if self.node=='DE':
            return 2 if target==3 else 4
        return 4 if target==3 else 10

    def step(self,now,target):''')
    text=replace_one(text,'(40 if target<self.mode else 4 if target==3 else 10)','self.delay(target)')
    text=replace_one(text,'policy=Policy()','policy=Policy(node)')
    text=replace_one(text,'time.sleep(5 if policy.mode==0 else 2)',"time.sleep(5 if node!='DE' and policy.mode==0 else 2)")
    compile(text,'manager.next','exec')
    Path('manager.next').write_text(text)
    test()


def test():
    before=runpy.run_path('manager.original')
    after=runpy.run_path('manager.next')
    for mode in range(4):
        for node in ('DE','RU'):
            old=list(before['params'](node,mode))
            new=list(after['params'](node,mode))
            assert len(new)==len(old)
            for x,y in zip(old,new):
                if node=='DE' and x[0] in after['GROUPS']['DE']['net'] and x[1]=='cpu.weight' and mode>=2:
                    assert y[:3]==x[:3] and y[-1]==(500 if mode==2 else 1000)
                else:
                    assert x==y
    old=before['Policy']()
    ru=after['Policy']('RU')
    for t in range(200):
        assert old.step(t,(t//18)%4)==ru.step(t,(t//18)%4)
    de=after['Policy']('DE')
    assert [de.step(t,v) for t,v in [(0,3),(2,1),(4,2),(6,2),(8,2),(10,3),(12,3),(14,0),(52,0),(54,0)]]==[1,1,1,1,2,2,3,3,3,0]
    ctl=after['Controller']('DE')
    trial=ctl.reconcile(3,True)
    for service in ('nginx','lastvn-direct-ws'):
        assert trial[service+'/cpu.weight']==[1000,'preserve']
    for service in ('xray','lastos-limits','lastvn-hq','haproxy','lastvn-ru6-ws'):
        assert trial[service+'/cpu.weight'][1]==1000
    print('DE_ADAPT_OK MANUAL_WEIGHTS_PRESERVED RU_UNCHANGED DRY_RUN_OK')


if __name__=='__main__':
    build()
