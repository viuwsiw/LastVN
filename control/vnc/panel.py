#!/usr/bin/python3 -I
"""LastVN local VNC dashboard. No network listener, logins or browser."""
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
import fcntl
import mmap
import os
from pathlib import Path
import select
import signal
import struct
import subprocess as sp
import sys
import termios
import time
import tty

from PIL import Image, ImageDraw, ImageFont, ImageChops

BASE = Path(__file__).resolve().parent
import runpy
people_ui = runpy.run_path(str(BASE/'people.py'))
W,H = 1280,800
FPS = 30
FG, MUTED, TEAL, BLUE, ORANGE = '#f1f5fb','#9baec4','#50e2bc','#7facff','#ffbf71'
PANEL,EDGE = '#131f31','#26364b'
UNITS = [('Xray','xray'),('LastOS','lastos-limits'),('Smart QoS','lastvn-hq'),
         ('WebSocket 1','lastvn-direct-ws'),('Мост RU','lastvn-ru6-ws'),('Nginx','nginx'),
         ('HAProxy','haproxy'),('Подписки','lastvn-subscription'),('Портал','lastvn-portal'),
         ('Docker','docker')]
BUTTONS = [(24,156,221,210),(24,222,221,276),(24,288,221,342),
           (24,698,221,756),(1060,36,1238,82),(24,354,221,408)]
EVENT = struct.Struct('@llHHi')


def read(file):
    return Path(file).read_text().strip()


def snapshot():
    net = Path('/sys/class/net/net0/statistics')
    mem = {l.split(':')[0]:int(l.split()[1]) for l in read('/proc/meminfo').splitlines()}
    cpu = list(map(int,read('/proc/stat').splitlines()[0].split()[1:9]))
    tcp = next(s.split() for s in read('/proc/net/sockstat').splitlines() if s.startswith('TCP:'))
    rows = read('/proc/net/netstat').splitlines()
    ext = next(dict(zip(a.split(),b.split())) for a,b in zip(rows[::2],rows[1::2]) if a.startswith('TcpExt:'))
    scale = os.sysconf('SC_PAGE_SIZE')/1048576
    return dict(t=time.monotonic(), cpu=sum(cpu), idle=cpu[3]+cpu[4],
        rx=int(read(net/'rx_bytes')),tx=int(read(net/'tx_bytes')),
        available=mem['MemAvailable']/1048576,total=mem['MemTotal']/1048576,
        pressure=int(ext['TCPMemoryPressures']), drops=int(ext['TCPRcvQDrop']),
        used=int(tcp[tcp.index('mem')+1])*scale, count=int(tcp[tcp.index('inuse')+1]),
        limits=[round(int(x)*scale) for x in read('/proc/sys/net/ipv4/tcp_mem').split()],
        uptime=int(float(read('/proc/uptime').split()[0])))


def services():
    try:
        p = sp.run(['/usr/bin/systemctl','is-active',*[u+'.service' for _,u in UNITS]],
                   capture_output=True,text=True,timeout=1)
        states = p.stdout.splitlines()
        if len(states)==len(UNITS):
            return states
    except (OSError,sp.TimeoutExpired):
        pass
    return ['unknown']*len(UNITS)


class Model:
    def __init__(self):
        self.prev = self.data = snapshot()
        self.hist = deque(maxlen=61)
        self.states = services()
        self.next = time.monotonic()+5
        self.page = 0
        self.people=[]
        self.person=None
        self.offset=0
        self.fresh=False
        self.refresh_people=0
        self.boxes=[]

    def tick(self,worker=None):
        old = self.data
        s = snapshot()
        dt = max(.001,s['t']-old['t'])
        self.hist.append([max(0,s[k]-old[k])*8e-6/dt for k in ('rx','tx')])
        self.cpu = max(0,min(100,100*(1-(s['idle']-old['idle'])/max(1,s['cpu']-old['cpu']))))
        self.prev,self.data = old,s
        if worker:
            if self.page==3 and s['t']>=self.refresh_people:
                worker.start('accounts',people_ui['accounts'])
                self.refresh_people=s['t']+3
            if s['t']>=self.next:
                worker.start('states',services)
                self.next=s['t']+5
            return
        if self.page==3 and s['t']>=self.refresh_people:
            try:
                self.people,self.fresh=people_ui['accounts']()
            except (OSError,ValueError,TypeError,KeyError,AttributeError):
                self.people,self.fresh=[],False
            self.refresh_people=s['t']+3
        if s['t']>=self.next:
            self.states = services()
            self.next = time.monotonic()+5

    def press(self,index):
        if index in (0,1,2,5):
            self.page=3 if index==5 else index
            self.refresh_people=0
            self.person=None
            self.offset=0
        if isinstance(index,tuple) and index[0]=='account':
            self.person=index[1]
            self.offset=0
        if index=='back':
            self.person=None
            self.offset=0
        if index in ('prev','next'):
            self.offset=max(0,self.offset+(1 if index=='next' else -1))
        if index==4:
            self.refresh_people=0
            self.next=0
        return index!=3


@lru_cache(maxsize=48)
def font(size,bold):
    return ImageFont.truetype(str(BASE/('DejaVuSans-Bold.ttf' if bold else 'DejaVuSans.ttf')),size)


@lru_cache(maxsize=1)
def brand():
    with Image.open(BASE/'logo.png') as im:
        rgb=im.convert('RGB')
        box=rgb.getbbox()
        return rgb.crop(box).resize((44,44),Image.Resampling.LANCZOS) if box else rgb.resize((44,44))


class Poller:
    """Never wait for external commands on the input thread."""
    def __init__(self):
        self.pool=ThreadPoolExecutor(max_workers=2)
        self.pending={}

    def start(self,k,fn):
        if k not in self.pending:
            self.pending[k]=self.pool.submit(fn)

    def collect(self,m):
        repaint=False
        for key,f in list(self.pending.items()):
            if not f.done():
                continue
            del self.pending[key]
            if key=='states':
                m.states=f.result() if not f.exception() else ['unknown']*len(UNITS)
                repaint=True
            elif m.page==3:
                m.people,m.fresh=f.result() if not f.exception() else ([],False)
                repaint=True
        return repaint


class Chart:
    """Render a second of samples once. The viewport pans by subpixels."""
    origin=(393,365)
    width,height=816,177
    step=815/60

    def __init__(self,m,top):
        self.start=m.data['t']
        self.strip=Image.new('RGB',(self.width+16,self.height),PANEL)
        d=ImageDraw.Draw(self.strip)
        for j in range(5):
            d.line((0,6+j*41,self.width+15,6+j*41),EDGE)
        ys=[]
        for k,col in enumerate((TEAL,BLUE)):
            points=[(round(815+(1-i)*self.step),round(170-v[k]*164/top))
                    for i,v in enumerate(reversed(m.hist))]
            ys.extend(y for x,y in points)
            if len(points)>1:
                d.line(points,col,3,joint='curve')
            if points:
                x,y=points[0]
                d.ellipse((x-3,y-3,x+3,y+3),col)
        self.y0=min(ys,default=170)-4
        self.strip=self.strip.crop((0,self.y0,self.width+16,max(ys,default=170)+5))
        self.height=self.strip.height
        self.origin=(393,365+self.y0)
        self.phase=None

    def frame(self,now):
        phase=min(1.,max(0.,now-self.start))*self.step
        if phase==self.phase:
            return None
        self.phase=phase
        a=int(phase)
        one=self.strip.crop((a,0,a+self.width,self.height))
        two=self.strip.crop((a+1,0,a+1+self.width,self.height))
        return Image.blend(one,two,phase-a)


@lru_cache(maxsize=256)
def glyph(text,size,bold,side):
    f=font(size,bold)
    anchor=side+'m'
    l,t,r,b=f.getbbox(text,anchor=anchor)
    mask=Image.new('L',(max(1,r-l),max(1,b-t)))
    ImageDraw.Draw(mask).text((-l,-t),text,font=f,fill=255,anchor=anchor)
    return mask,l,t


def draw(m):
    image = Image.new('RGB',(W,H),'#0a111e')
    d = ImageDraw.Draw(image)
    def label(x,y,t,size=18,c=FG,b=False,side='l'):
        if m.page==3:
            d.text((x,y),str(t),font=font(size,b),fill=c,anchor=side+'m')
        else:
            mask,l,top=glyph(str(t),size,b,side)
            image.paste(c,(x+l,y+top,x+l+mask.width,y+top+mask.height),mask)
    def card(x,y,r,z,c=PANEL,edge=EDGE):
        d.rounded_rectangle((x,y,r,z),15,c,edge,width=1)
    def bar(x,y,w,value,color):
        d.rounded_rectangle((x,y,x+w,y+7),4,'#293952')
        if value>0:
            d.rounded_rectangle((x,y,x+max(6,int(w*min(value,1))),y+7),4,color)
    m.boxes=[]
    m.chart=None
    s=m.data
    active=m.states.count('active')
    health = active==len(UNITS)
    d.rectangle((0,0,244,H),'#0e1929')
    d.line((244,0,244,H),EDGE)
    d.rounded_rectangle((24,29,85,90),14,'#000000')
    image.paste(brand(),(33,38))
    label(97,60,'LastVN',29,FG,True)
    label(34,114,'DE  /  UBUNTU 26.04',14,MUTED,True)
    for i,title in enumerate(['Обзор','Сеть','Службы','Пользователи']):
        x,y,r,z=BUTTONS[i if i<3 else 5]
        if i==m.page:
            card(x,y,r,z,'#153a3e','#215454')
        label(x+20,y+27,'0'+str(i+1),14,TEAL if i==m.page else MUTED,True)
        label(x+51,y+27,title,16 if i==3 else 18,TEAL if i==m.page else FG,True)
    label(34,577,'Время работы',15,MUTED)
    up=s['uptime']
    label(34,612,f"{up//86400} д  {up//3600%24:02} ч  {up//60%60:02} м",19,FG,True)
    label(34,663,'Esc  ·  выход в оболочку',14,MUTED)
    card(*BUTTONS[3],'#223148','#3a4b64')
    label(122,727,'>_  Терминал',19,FG,True,'m')
    label(286,57,['Обзор сервера','Сетевые показатели','Службы сервера','Пользователи'][m.page],30,FG,True)
    label(1034,60,time.strftime('%H:%M:%S UTC',time.gmtime()),17,MUTED,False,'r')
    card(*BUTTONS[4])
    label(1149,59,'Обновить',17,TEAL,True,'m')
    d.line((286,107,1238,107),EDGE)
    if m.page==3:
        people_ui['render'](m,label,card,font,FG,MUTED,TEAL,ORANGE,m.boxes)
    elif m.page==2:
        label(286,145,'Состояние systemd   /   обновление каждые 5 секунд',17,MUTED)
        for i,((name,unit),state) in enumerate(zip(UNITS,m.states)):
            x,y=286+i%2*486,181+i//2*116
            card(x,y,x+466,y+99)
            label(x+22,y+31,name,21,FG,True)
            label(x+22,y+68,unit+'.service',16,MUTED)
            label(x+445,y+32,'активна' if state=='active' else state,16,TEAL if state=='active' else ORANGE,True,'r')
    else:
        rx,tx=m.hist[-1] if m.hist else (0,0)
        ram=s['total']-s['available']
        items=[('Загрузка CPU',f"{getattr(m,'cpu',0):.1f} %",getattr(m,'cpu',0)/100,TEAL),
               ('Память',f"{ram:.2f} / {s['total']:.1f} ГиБ",ram/s['total'],BLUE),
               ('Службы',f'{active} из {len(UNITS)}',active/len(UNITS),TEAL if health else ORANGE)]
        if m.page:
            items=[('Входящий трафик',f'{rx:.1f} Мбит/с',rx/25000,TEAL),
                   ('Исходящий трафик',f'{tx:.1f} Мбит/с',tx/25000,BLUE),
                   ('TCP в работе',str(s['count']),None,MUTED)]
        for i,(name,value,frac,col) in enumerate(items):
            x=286+i*324
            card(x,139,x+304,273)
            label(x+22,168,name,16,MUTED)
            label(x+22,210,value,25,FG,True)
            if frac is not None:
                bar(x+22,245,260,frac,col)
        card(286,296,1238,588)
        label(310,331,'Трафик net0',21,FG,True)
        label(1208,331,f'↓  {rx:.1f} Мбит/с     ↑  {tx:.1f} Мбит/с',17,FG,True,'r')
        top=max(10,max((max(v) for v in m.hist),default=0)*1.12)
        for j in range(5):
            y=371+j*41
            d.line((393,y,1208,y),EDGE)
            label(374,y,f'{top*(4-j)/4:.0f}',13,MUTED,False,'r')
        m.chart=Chart(m,top)
        image.paste(m.chart.frame(time.monotonic()),m.chart.origin)
        label(315,561,'Мбит/с',13,MUTED)
        label(393,561,'Вход',14,TEAL,True)
        label(461,561,'Выход',14,BLUE,True)
        label(1208,561,'Последние 60 отсчётов',14,MUTED,False,'r')
        card(286,610,1238,755)
        low,threshold,cap=s['limits']
        label(310,643,'Память TCP',19,FG,True)
        label(310,687,f"{s['used']:.1f} / {cap} МиБ",23,FG,True)
        bar(310,724,326,s['used']/cap,ORANGE if s['used']>=threshold else TEAL)
        label(690,645,f'Порог нагрузки TCP      {threshold} МиБ',16,MUTED)
        label(690,685,f"Эпизоды с загрузки ОС       {s['pressure']:,}",16)
        label(690,722,f"Сбросы на приёме TCP       {s['drops']:,}",16)
    label(287,778,'1–4   Разделы       R   Обновить       Esc   Терминал',14,MUTED)
    label(1238,778,'LASTVN   /   DE',14,MUTED,True,'r')
    return image


def hit(x,y):
    return next((i for i,(l,t,r,b) in enumerate(BUTTONS) if l<=x<=r and t<=y<=b),None)


class Pointer:
    def __init__(self):
        self.x,self.y=W//2,H//2
        self.pressed=False
        self.ignore=False

    def feed(self,data,axes,boxes=()):
        clicks=[]
        for _,_,kind,code,value in EVENT.iter_unpack(data):
            if kind==0 and code==3:
                self.ignore=True
                self.pressed=False
            if kind==0 and code==0:
                if self.pressed:
                    action=hit(self.x,self.y)
                    for (l,t,r,b),target in boxes:
                        if l<=self.x<=r and t<=self.y<=b:
                            action=target
                            break
                    clicks.append(action)
                self.pressed=self.ignore=False
            if self.ignore:
                continue
            if kind==3 and code in axes:
                lo,hi=axes[code]
                value=round((value-lo)*((W,H)[code]-1)/(hi-lo))
                if code==0:
                    self.x=value
                else:
                    self.y=value
            if kind==2 and code in (0,1):
                if code==0:
                    self.x+=value
                else:
                    self.y+=value
            if kind==1 and code==272 and value==1:
                self.pressed=True
            self.x=min(W-1,max(0,self.x))
            self.y=min(H-1,max(0,self.y))
        return clicks


def mouse_devices():
    devices={}
    for path in Path('/sys/class/input').glob('event*'):
        try:
            if 'VMMouse' not in read(path/'device/name'):
                continue
            fd=os.open('/dev/input/'+path.name,os.O_RDONLY|os.O_NONBLOCK)
            axes={}
            if int(read(path/'device/capabilities/abs'),16)&3==3:
                for i in [0,1]:
                    axes[i]=struct.unpack('6i',fcntl.ioctl(fd,0x80184540+i,bytes(24)))[1:3]
            devices[fd]=Pointer(),axes
        except OSError:
            continue
    return devices


def active():
    return read('/sys/class/tty/tty0/active')=='tty1'


def end(*args):
    raise SystemExit(0)


def cursor(image,x,y):
    d=ImageDraw.Draw(image)
    d.polygon([(x,y),(x,y+24),(x+6,y+18),(x+11,y+28),(x+15,y+26),
               (x+10,y+16),(x+19,y+16)],'#ffffff','#081421',width=2)


class Surface:
    """Copy changed pixels only. The background never contains the pointer."""
    def __init__(self,buffer):
        self.buffer=buffer
        self.last=None
        self.position=None
        self.written=0

    def blit(self,pixels,x,y):
        w,h=pixels.size
        data=memoryview(pixels.tobytes('raw','BGRX'))
        row=4*w
        off=(y*W+x)*4
        if w==W:
            self.buffer[off:off+len(data)]=data
        else:
            for start in range(0,len(data),row):
                self.buffer[off:off+row]=data[start:start+row]
                off+=W*4
        self.written+=len(data)

    def tile(self,x,y,show):
        img=self.last.crop((x,y,min(W,x+21),min(H,y+30)))
        if show:
            cursor(img,0,0)
        self.blit(img,x,y)

    def animate(self,chart,now):
        patch=chart.frame(now)
        if patch is None:
            return
        x,y=chart.origin
        self.last.paste(patch,(x,y))
        self.blit(patch,x,y)
        px,py=self.position
        if px<x+patch.width and px+21>x and py<y+patch.height and py+30>y:
            self.tile(px,py,True)

    def present(self,base,x,y):
        changed=base is not self.last
        if not changed and self.position==(x,y):
            return
        if self.position is not None:
            self.tile(*self.position,False)
        if self.last is None:
            self.blit(base,0,0)
        elif changed:
            diff=ImageChops.difference(base,self.last)
            for top in range(0,H,40):
                box=diff.crop((0,top,W,top+40)).getbbox()
                if box:
                    l,t,r,b=box
                    self.blit(base.crop((l,top+t,r,top+b)),l,top+t)
        self.last=base
        self.position=x,y
        self.tile(x,y,True)


def gui():
    if (os.getuid()!=0 or not os.isatty(0) or os.ttyname(0)!='/dev/tty1'
            or os.tcgetpgrp(0)!=os.getpgrp() or not active()):
        raise SystemExit('Запустите lastvn-panel в локальной консоли tty1 после входа root.')
    devices=mouse_devices()
    if not devices:
        raise SystemExit('Нет виртуальной мыши.')
    model=Model()
    old=termios.tcgetattr(0)
    fb=os.open('/dev/fb0',os.O_RDWR)
    var=struct.unpack_from('20I',fcntl.ioctl(fb,0x4600,bytes(160)))
    if (var[:7]!=(W,H,W,H,0,0,32) or var[8:16]!=(16,8,0,8,8,0,0,8)
            or int(read('/sys/class/graphics/fb0/stride'))!=W*4):
        raise SystemExit('Поддерживается экран DE 1280×800 BGRX.')
    for sig in [signal.SIGTERM,signal.SIGHUP,signal.SIGINT,signal.SIGQUIT]:
        signal.signal(sig,end)
    screen=mmap.mmap(fb,W*H*4)
    surface=Surface(screen)
    worker=Poller()
    try:
        # Keep the VT in text mode so even a hard kill leaves a usable console.
        tty.setraw(0)
        os.write(1,b'\x1b[?25l\x1b[2J\x1b[H')
        x,y=W//2,H//2
        base=model.chart=None
        due=0
        dirty=True
        paint=frame=time.monotonic()
        while active():
            timeout=min(due,paint) if dirty else due
            if model.chart is not None or worker.pending:
                timeout=min(timeout,frame)
            ready,_,_=select.select([0,*devices],[],[],max(0,min(.25,timeout-time.monotonic())))
            clicks=[]
            for fd in ready:
                if fd==0:
                    keys=os.read(fd,256)
                    if not keys or any(k in keys for k in (3,4,27,113,81)):
                        return
                    for k in keys:
                        if k==52:
                            clicks.append(5)
                        if k in b'123':
                            clicks.append(k-49)
                        if k in b'rR':
                            clicks.append(4)
                else:
                    events=os.read(fd,EVENT.size*128)
                    if not events:
                        return
                    pointer,axes=devices[fd]
                    if not axes:
                        pointer.x,pointer.y=x,y
                    clicks.extend(pointer.feed(events,axes,model.boxes))
                    x,y=pointer.x,pointer.y
                    dirty=True
            for index in clicks:
                if not model.press(index):
                    return
                base=None
                if index in (4,5):
                    due=0
            if time.monotonic()>=due:
                model.tick(worker)
                due=due+1 if due>model.data['t']-.1 else model.data['t']+1
                base=None
            if worker.collect(model):
                base=None
            if base is None:
                base=draw(model)
                dirty=True
                paint=0
            if dirty and time.monotonic()>=paint and active():
                surface.present(base,x,y)
                dirty=False
                paint=time.monotonic()+1/60
            now=time.monotonic()
            if now>=frame:
                if model.chart is not None and base is surface.last and active():
                    surface.animate(model.chart,now)
                frame+= (1+int((now-frame)*FPS))/FPS
    finally:
        worker.pool.shutdown(wait=False,cancel_futures=True)
        termios.tcsetattr(0,termios.TCSAFLUSH,old)
        os.write(1,b'\x1b[0m\x1b[?25h\x1b[2J\x1b[H')
        screen.close()
        os.close(fb)
        for fd in devices:
            os.close(fd)


def selftest():
    m=Model()
    m.tick()
    assert len(m.states)==10
    for i,(x,y,r,b) in enumerate(BUTTONS):
        for axes in ({0:(0,65535),1:(0,65535)},{}):
            ptr=Pointer()
            stream=b''
            for code,v in enumerate(((x+r)//2,(y+b)//2)):
                size=(W,H)[code]
                val=round(v*65535/(size-1)) if axes else v-size//2
                stream+=EVENT.pack(0,0,3 if axes else 2,code,val)
            stream+=EVENT.pack(0,0,1,272,1)+EVENT.pack(0,0,0,0,0)
            assert ptr.feed(stream,axes)==[i]
        assert m.press(i)==(i!=3)
        if i<3:
            assert m.page==i
            frame=draw(m)
            cursor(frame,800,400)
            assert len(frame.tobytes('raw','BGRX'))==W*H*4
    assert hit(0,0) is None
    assert m.page==3
    example=dict(time=int(time.time()),platform='Android',model='Phone',client='INCY')
    m.people=[dict(name='Demo'+str(i),devices=[example]*5,live=dict(count=8,download=99.5,upload=7.8),ips=[],cap=0) for i in range(10)]
    m.fresh=True
    draw(m)
    assert len(m.boxes)==10
    m.press(m.boxes[0][1])
    draw(m)
    assert m.person=='Demo0'
    m.press('next')
    draw(m)
    assert m.offset==1
    m.press('back')
    assert m.person is None
    stats=[dict(email='Demo0',ips=[dict(ip=x,lastSeen=stamp) for x,stamp in [('127.0.0.1',99),('1.1.1.1',50),('8.8.8.8',99),('9.9.9.9',99)]])]
    assert people_ui['peer_map'](stats,{'Demo0'},100,{'127.0.0.1','1.1.1.1','8.8.8.8'})=={'Demo0':['8.8.8.8']}
    screen=bytearray(W*H*4)
    surface=Surface(screen)
    for page in [0,1,2,0]:
        m.page=page
        m.tick()
        base=draw(m)
        for x,y in [(10,100),(1279,799),(0,0),(870,233),(874,235)]:
            surface.present(base,x,y)
            expect=base.copy()
            cursor(expect,x,y)
            assert screen==expect.tobytes('raw','BGRX')
    m.hist=deque([(i*11%131,i*23%117) for i in range(61)],maxlen=61)
    m.data['t']=time.monotonic()
    base=draw(m)
    surface.present(base,657,430)
    for i in range(FPS):
        surface.animate(m.chart,m.data['t']+(i+1)/FPS)
        expect=base.copy()
        cursor(expect,657,430)
        assert screen==expect.tobytes('raw','BGRX')
    surface.written=0
    start=time.monotonic()
    for i in range(1000):
        surface.present(base,100+i,100+i%300)
    cost=(time.monotonic()-start)*1000/1000
    assert surface.written<=5040000
    print('MODEL_RENDER_CLICK_OK',surface.written//1000,round(cost,3),'ms per move')


if __name__=='__main__':
    if sys.argv[1:]==['--test']:
        selftest()
    elif not sys.argv[1:]:
        gui()
    else:
        sys.exit(2)
