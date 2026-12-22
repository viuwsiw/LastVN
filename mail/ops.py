"""DE-only SMTP egress reconciliation, queue health and transactional HTML."""
import fcntl,ipaddress,json,os,shlex,shutil,smtplib,ssl,subprocess as sp,sys,tempfile,time
from pathlib import Path
from contextlib import closing
ROOT=Path('/opt/lastvn-mx')
APP=Path('/opt/lastvn-portal')
HERE=Path(__file__).resolve().parent
UNIT=Path('/etc/systemd/system/lastvn-mx-health')
DC=['docker','compose','-p','lastvn-mx','-f',str(ROOT/'compose.yaml')]
TAG='lastvn-mx-25'
IPT=['iptables','-w','5','-t','nat']
STATE=ROOT/'ops-backup'
def run(*cmd):
    return sp.check_output(cmd,timeout=30,text=True).strip()
def need(value,msg):
    if not value: raise RuntimeError(msg)
def network():
    cid=run(*DC,'ps','-q','mx')
    if not cid: return None
    box=json.loads(run('docker','inspect',cid))[0]
    net,=box['NetworkSettings']['Networks'].values()
    addr=ipaddress.IPv4Address(net['IPAddress'])
    cfg=box['Config']
    host=cfg['Hostname']
    need(addr.is_private and (host=='mail.lastvn.ru' or (host=='mail' and cfg.get('Domainname')=='lastvn.ru')),'UNKNOWN_MX')
    return str(addr)
def reconcile(addr):
    rules=[shlex.split(line)[2:] for line in run(*IPT,'-S','POSTROUTING').splitlines() if TAG in line]
    if addr:
        desired=['-s',addr+'/32','-o','net0','-p','tcp','-m','tcp','--dport','25','-m','comment','--comment',TAG,'-j','MASQUERADE']
        if desired not in rules: run(*IPT,'-I','POSTROUTING','1',*desired)
    for rule in rules:
        if TAG in rule and (not addr or rule!=desired): run(*IPT,'-D','POSTROUTING',*rule)
def health():
    addr=network()
    reconcile(addr)
    need(addr,'MX_STOPPED')
    queue=[json.loads(line) for line in run(*DC,'exec','-T','mx','postqueue','-j').splitlines()]
    delayed=sum(item['queue_name'] in ('deferred','hold') for item in queue)
    age=max([int(time.time()-q['arrival_time']) for q in queue]+[0])
    result=f'queue={len(queue)} deferred={delayed} oldest_seconds={age}'
    if delayed or age>300 or len(queue)>50:
        sp.run(['logger','-p','mail.warning','-t','lastvn-mx',result],check=True)
        raise RuntimeError(result)
    print('MX_QUEUE_OK',result)
def inbound():
    with smtplib.SMTP('mail.lastvn.ru',25,timeout=10) as smtp:
        smtp.starttls(context=ssl.create_default_context())
        smtp.ehlo()
        need(smtp.mail('')[0]==250,'MAIL_FROM_FAILED')
        code,_=smtp.rcpt('support@lastvn.ru')
        smtp.rset()
        need(code in (250,251),'RCPT_FAILED '+str(code))
    print('MX_LOCAL_RCPT_OK')
def install(path,body,mode=0o644):
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        f.write(body)
        os.fchmod(f.fileno(),mode)
    os.replace(f.name,path)
def layout():
    path=APP/'delivery.py'
    old=path.read_text()
    anchor='def deliver(msg,mail,cfg):\n'
    need(old.count(anchor)==1 and 'mail_layout' not in old and (not (APP/'mail_layout.py').exists() or (APP/'mail_layout.py').read_bytes()==(HERE.parent/'portal/mail_layout.py').read_bytes()),'UNKNOWN_DELIVERY')
    new=old.replace(anchor,anchor+"    from mail_layout import decorate\n    decorate(msg)\n")
    # Keep both MIME alternatives when Postbox is in use.
    key="'Text':{'Data':msg.get_content(),'Charset':'UTF-8'}"
    need(old.count(key)==1,'UNKNOWN_POSTBOX')
    new=new.replace(key,"'Text':{'Data':msg.get_body(preferencelist=('plain',)).get_content(),'Charset':'UTF-8'}, **({'Html':{'Data':msg.get_body(preferencelist=('html',)).get_content(),'Charset':'UTF-8'}} if msg.is_multipart() else {})")
    compile(new,str(path),'exec')
    STATE.mkdir(mode=0o700)
    shutil.copy2(path,STATE/'delivery.py')
    install(APP/'mail_layout.py',(HERE.parent/'portal/mail_layout.py').read_bytes())
    install(STATE/'installed',new.encode(),0o600)
    install(path,new.encode())
    print('HTML_INSTALLED_PENDING_PORTAL_RESTART')
def rollback():
    path=APP/'delivery.py'
    need(path.read_bytes()==(STATE/'installed').read_bytes(),'LATER_MAIL_CHANGE')
    run('systemctl','disable','--now',UNIT.name+'.timer')
    addr=network()
    if addr:
        old=['POSTROUTING','-s',addr+'/32','-o','net0','-p','tcp','--dport','25','-j','MASQUERADE']
        if sp.run([*IPT,'-C',*old]).returncode:run(*IPT,'-A',*old)
    reconcile(None)
    install(path,(STATE/'delivery.py').read_bytes())
    # Keep the imported module until the portal has been restarted.
    for suffix in ('.service','.timer'): UNIT.with_suffix(suffix).unlink()
    run('systemctl','daemon-reload')
    STATE.rename(ROOT/('ops-restored-'+str(time.time_ns())))
    print('MAIL_RESTORED_RESTART_PORTAL')

def setup():
    need(network(),'MAIL_NOT_RUNNING')
    if STATE.exists() and UNIT.with_suffix('.timer').exists():
        health()
        inbound()
        return
    need(not STATE.exists() and not UNIT.with_suffix('.timer').exists(),'CHECK_PARTIAL_INSTALL')
    install(ROOT/'ops.py',Path(__file__).read_bytes(),0o700)
    install(UNIT.with_suffix('.service'),b'''[Unit]
Description=LastVN mail NAT and queue health
After=docker.service
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -IB /opt/lastvn-mx/ops.py health
''')
    install(UNIT.with_suffix('.timer'),b'''[Unit]
Description=Keep LastVN mail online
[Timer]
OnBootSec=15s
OnUnitActiveSec=45s
AccuracySec=3s
[Install]
WantedBy=timers.target
''')
    reconcile(network())
    old=['POSTROUTING','-s','172.17.0.2/32','-o','net0','-p','tcp','--dport','25','-j','MASQUERADE']
    if network()=='172.17.0.2' and sp.run([*IPT,'-C',*old]).returncode==0:
        run(*IPT,'-D',*old)
    run('systemctl','daemon-reload')
    run('systemctl','enable','--now',UNIT.name+'.timer')
    print('MX_NAT_TIMER_OK')
    layout()
    health()
    inbound()
if __name__=='__main__':
    need(os.geteuid()==0,'ROOT_ONLY')
    with open('/run/lock/lastvn-mx-ops.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        {'install':setup,'health':health,'inbound':inbound,'rollback':rollback}[sys.argv[1]]()
