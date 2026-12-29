"""Read existing local counters. Never infer a VPN peer from profile downloads."""
import ipaddress
import json
from pathlib import Path
import subprocess as sp
import time
import unicodedata


def read(path):
    try:
        v=json.loads(Path(path).read_bytes())
        return v if isinstance(v,dict) else {}
    except (OSError,ValueError):
        return {}


def clean(v):
    return ' '.join(''.join(c for c in str(v or '')[:128]
                            if not unicodedata.category(c).startswith('C')).split())[:64]


def peer_map(users,active,now,live):
    result={}
    for user in users:
        name=user.get('email')
        if name not in active:
            continue
        for item in user.get('ips',[]):
            try:
                addr=ipaddress.ip_address(item['ip'])
                age=now-int(item['lastSeen'])
            except (KeyError,TypeError,ValueError):
                continue
            if (0<=age<=10 and addr.is_global and not addr.is_multicast and
                str(addr) in live):
                result.setdefault(name,set()).add(str(addr))
    return {k:sorted(v) for k,v in result.items()}


def peers(active,now):
    # Only use a local stats API on a direct, authenticated, non-proxied ingress.
    # Require both a recent user attribution AND a live socket on that ingress.
    if not active:
        return {}
    cfg=read('/usr/local/etc/xray/config.json')
    api=cfg.get('api',{}).get('listen','')
    if not api.startswith('127.0.0.1:') or not api.split(':')[-1].isdigit():
        return {}
    listeners=cfg.get('inbounds',[])
    ports=set()
    for inbound in listeners:
        opt=inbound.get('streamSettings',{})
        if (inbound.get('protocol')!='vless' or opt.get('network') not in ('tcp','raw')
            or opt.get('sockopt',{}).get('acceptProxyProtocol')
            or inbound.get('listen') in ('127.0.0.1','::1') or not inbound.get('settings',{}).get('clients')):
            return {}
        ports.add(str(inbound['port']))
    if not ports:
        return {}
    raw=sp.check_output(['/usr/local/bin/xray','api','statsonlineiplist',
                         '--server='+api,'-all','--timeout=1'],timeout=1.5,stderr=sp.DEVNULL)
    rows=sp.check_output(['/usr/bin/ss','-Htnp','state','established'],text=True,timeout=1,stderr=sp.DEVNULL)
    live=set()
    for line in rows.splitlines():
        fields=line.split()
        if len(fields)>=5 and '"xray"' in line and fields[2].rsplit(':',1)[-1] in ports:
            live.add(fields[3].rsplit(':',1)[0].strip('[]'))
    return peer_map(json.loads(raw).get('users',[]),active,now,live)


def accounts():
    now=int(time.time())
    snapshot=read('/run/lastvn-data/vpn-sessions.json')
    policy=read('/etc/lastos-limits.json')
    allowed={n for n,p in policy.items() if isinstance(p,dict) and not p.get('blocked')}
    fresh=0<=now-int(snapshot.get('stamp',0))<=20
    rows={r['name']:r for r in snapshot.get('rows',[]) if fresh and r.get('name') in allowed}
    devices={}
    if 0<=now-int(snapshot.get('updated',0))<=20:
        for d in snapshot.get('devices',[]):
            info=d.get('profile') or {}
            if d.get('name') in allowed and 0<=now-int(info.get('time',0))<86400:
                devices.setdefault(d['name'],[]).append(info)
    try:
        ips=peers(rows,now)
    except (ValueError,KeyError,OSError,TypeError,AttributeError,sp.SubprocessError):
        ips={}
    return [dict(name=n,cap=policy[n].get('mbps',0),live=rows.get(n),devices=devices.get(n,[]),
                 ips=ips.get(n,[])) for n in sorted(allowed,key=str.casefold)],fresh


def speed(v):
    return '—' if v is None else f'{float(v):.1f}'


def render(m, label, card, font, fg, muted, teal, orange, boxes):
    def fit(text,w,size=16,bold=False):
        t=clean(text)
        f=font(size,bold)
        if f.getlength(t)<=w:
            return t
        while t and f.getlength(t+'…')>w:
            t=t[:-1]
        return t+'…'
    def click(rect,action):
        boxes.append((rect,action))
    rows=m.people
    selected=next((x for x in rows if x['name']==m.person),None)
    if selected:
        a=selected
        card(286,124,449,166)
        label(367,145,'‹   К списку',16,teal,True,'m')
        click((286,124,449,166),'back')
        label(474,145,fit(a['name'],740,21,True),21,fg,True)
        live=a['live'] or {}
        card(286,182,1238,340)
        for x,title,value in [(310,'Скачивание',speed(live.get('download'))+' Мбит/с'),
                              (551,'Отдача',speed(live.get('upload'))+' Мбит/с'),
                              (775,'Соединения',str(live.get('count','—'))),
                              (977,'Личный лимит',str(a['cap'])+' Мбит/с' if a['cap'] else 'Общий пул')]:
            label(x,209,title,15,muted)
            label(x,246,value,20,fg,True)
        label(310,303,'IP VPN',16,muted,True)
        label(405,303,fit(', '.join(a['ips']) or 'Нет подтверждённого адреса сессии',790,17),17)
        label(286,376,'Устройства за 24 часа',20,fg,True)
        label(1238,376,'По обновлениям подписки',15,muted,False,'r')
        entries=a['devices']
        m.offset=min(m.offset,max(0,(len(entries)-1)//4))
        for i,row in enumerate(entries[4*m.offset:4*m.offset+4]):
            y=407+69*i
            card(286,y,1238,y+59)
            label(306,y+30,fit(row.get('model') or 'Модель неизвестна',333,16,True),16,fg,True)
            label(663,y+30,fit(row.get('platform') or '—',228))
            label(904,y+30,fit(row.get('client') or '—',115),16,teal)
            label(1215,y+30,time.strftime('%d.%m %H:%M UTC',time.gmtime(row['time'])),15,muted,False,'r')
        if not entries:
            label(308,469,'Данных об устройствах за сутки нет',17,muted)
        label(286,712,'Устройство из подписки может быть отключено.',15,muted)
        pages=max(1,(len(entries)+3)//4)
    else:
        pages=max(1,(len(rows)+7)//8)
        m.offset=min(m.offset,pages-1)
        n=sum(bool(r['live']) for r in rows)
        label(286,141,f"Доступ есть у {len(rows)}   /   В QoS сейчас {n}" if m.fresh else 'Нет свежих данных QoS',17,teal if m.fresh else orange,True)
        label(1238,141,'Нажмите на аккаунт для подробностей',15,muted,False,'r')
        for x,t in [(303,'Аккаунт'),(534,'↓ Мбит/с'),(653,'↑ Мбит/с'),(774,'Соед.'),(861,'Устр.'),(951,'IP VPN')]:
            label(x,188,t,15,muted,True)
        for i,row in enumerate(rows[8*m.offset:8*m.offset+8]):
            y=210+i*58
            live=row['live'] or {}
            card(286,y,1238,y+49)
            label(304,y+25,fit(row['name'],212,16,True),16,teal if live else fg,True)
            label(534,y+25,speed(live.get('download')),16)
            label(653,y+25,speed(live.get('upload')),16)
            label(774,y+25,live.get('count','—'),16)
            label(861,y+25,str(len(row['devices'])) if row['devices'] else '—',16)
            label(951,y+25,fit(', '.join(row['ips']) or '—',225),16)
            label(1208,y+25,'›',24,teal)
            click((286,y,1238,y+49),('account',row['name']))
        label(286,705,'Скорость по QoS. Устройства по обновлениям за сутки.',15,muted)
        label(286,734,'Прочерк означает, что подтверждённых данных нет.',15,muted)
    if pages>1:
        for x,action,title in [(984,'prev','‹'),(1178,'next','›')]:
            card(x,693,x+60,743)
            label(x+30,718,title,25,teal,True,'m')
            click((x,693,x+60,743),action)
        label(1110,718,f'{m.offset+1} / {pages}',16,fg,True,'m')
