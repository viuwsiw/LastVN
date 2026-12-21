"""Generate a small, checksum-pinned updater from a reviewed portal baseline."""
import subprocess, difflib,hashlib
from . import ROOT,VERSION

edits={}
for name in ['portal.py','telegram_bot.py','index.html']:
    src='navigation.html' if name=='index.html' else name
    old=subprocess.check_output(['git','show','7c1820a:portal/'+src]).decode().splitlines(True)
    new=(ROOT.parent/src).read_text().splitlines(True)
    edits[name]=[]
    for group in difflib.SequenceMatcher(None,old,new,autojunk=False).get_grouped_opcodes(1):
        a,b=group[0],group[-1]
        before=''.join(old[a[1]:b[2]])
        after=''.join(new[a[3]:b[4]])
        assert ''.join(old).count(before)==1
        edits[name].append((before,after))
files=['__init__.py','records.py','pg.py','consent.txt','offer.txt','shop.html','shop.nginx']
hashes={f:hashlib.sha256((ROOT/f).read_bytes()).hexdigest() for f in files}
template=(ROOT/'deploy.py').read_text()
a,b=template.split('APP=Path',1)
(ROOT/'update.py').write_text(a+f'EDITS={edits!r}\nHASHES={hashes!r}\nVERSION={VERSION!r}\nAPP=Path'+b)
