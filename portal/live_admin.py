"""One private, editable owner screen. Never replay a mutation on refresh."""
import json
import re
import time
from pathlib import Path

import manager
import visits

view = None
SNAP = Path('/run/lastvn-data/vpn-sessions.json')


def speed(row):
    def fmt(k):
        v = row.get(k)
        return '—' if v is None else f'{v:.2f}'.replace('.', ',')
    return f"↓ {fmt('download')}    ↑ {fmt('upload')} Мбит/с"


def overview(d):
    def val(k):
        return d.get(k, '—')
    nodes = '   '.join({True:'🟢',False:'🔴',None:'⚪'}[d['nodes'][k]]+' '+title
                       for k,title in [('de','DE'),('ru','RU'),('mail','Вход')])
    stamp = time.strftime('%H:%M:%S МСК',time.gmtime(d['stamp']+10800)) if 'stamp' in d else 'нет замера'
    return (f"LastVN   /   Обзор     {stamp}\n{nodes}\n\n"
            f"⚡  Канал DE   ·   Мбит/с\n↓ {val('rx')} приём     ↑ {val('tx')} отдача\n\n"
            f"👥  Подписки   ·   {val('total')} всего\n"
            f"{val('connected')} онлайн     {val('active')} с трафиком\n\n"
            f"🖥  Германия\nCPU {val('cpu')}%     RAM {val('ram')}%")


def render(bot,a,db,uid,action):
    if action=='network':
        import network_quality
        text,rows = network_quality.bot_text(),[[('← Обзор','live')]]
    elif action in ('live','nodes','counts'):
        text,rows = bot.dashboard(a.dashboard(),action,False)
        if action=='live':
            rows = rows + [[('Диагностика сети','network')]]
    elif re.fullmatch(r'web(?::[0-9]{1,6})?',action):
        text,rows = visits.bot_report(db,action)
    elif re.fullmatch(r'm:(?:list(?::[0-9]{1,6})?|(?:sessions|devices|history):[0-9]{1,6}|view:[a-f0-9]{24})',action):
        text,rows = manager.menu(a,uid,action,True)
        if action.startswith('m:view:'):
            name = next((n for n,item in a.catalog().items() if manager.ref(n,item)==action[7:]),None)
            if name:
                if name.lower()=='mama_test':
                    text='🛡  '+name+'  ·  Защищённый аккаунт'
                else:
                    text=text.replace('LastOS · ','👤  ',1).replace('Скорость · ','Лимит скорости · ')
                try:
                    snap=json.loads(SNAP.read_text())
                    if 0 <= time.time()-snap['stamp'] <= 20:
                        row=next((x for x in snap['rows'] if x['name']==name),None)
                        text+='\n\n'+(speed(row) if row else 'Нет активных соединений')
                except (ValueError,OSError,KeyError,TypeError):
                    pass
                import network_quality
                text+=network_quality.account_text(name)
                rows.insert(0,[('🌐 Домены за час','domains:'+action[7:])])
    elif re.fullmatch(r'domains:[a-f0-9]{24}',action):
        import domain_stats
        text,rows = domain_stats.report(a,action[8:])
    else:
        return
    rows = [[b for b in row if not b[0].startswith('↻')] for row in rows]
    return text,[r for r in rows if r]+[[('⏸ Остановить','pause')]]


def cancel(uid):
    global view
    if view and view[0]==uid:
        view=None


def show(bot,a,db,uid,action,target):
    global view
    if action=='pause':
        bot.screen(uid,target,'LastVN · Автообновление остановлено.',[[('▶ Открыть обзор','live')]])
        return True
    action={'/start':'live','/web':'web','/admin':'live','/start admin':'live','users':'m:list'}.get(action,action)
    result=render(bot,a,db,uid,action)
    if not result:
        return False
    message_id=bot.screen(uid,target,*result)
    if message_id:
        view=(uid,message_id,action,result,time.monotonic()+5)
    return True


def tick(bot,a):
    global view
    if not view or time.monotonic()<view[4]:
        return
    uid,mid,action,old,_=view
    try:
        db=a.connect()
        try:
            if not bot.authorized(a,db,uid) or uid in manager.waiting:
                view=None
                return
            result=render(bot,a,db,uid,action)
        finally:
            db.close()
        if result!=old:
            body=bot.screen_body(uid,*result)
            bot.call(bot.token,'editMessageText',message_id=mid,**body)
        view=(uid,mid,action,result,time.monotonic()+5)
    except Exception as exc:
        print('Live admin',type(exc).__name__,flush=True)
        if getattr(exc,'permanent',False):
            view=None
        else:
            view=(uid,mid,action,old,time.monotonic()+max(10,getattr(exc,'retry',0)))
