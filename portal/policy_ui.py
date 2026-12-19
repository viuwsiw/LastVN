"""Small idempotent changes shared by the static build and the DE updater."""
import base64
import hashlib
import re

NOTICE = """<aside id="policyNotice" aria-label="Обработка персональных данных">
<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" aria-hidden="true"><path d="M12 2 3.5 5.5V12q0 6 8.5 10 8.5-4 8.5-10V5.5Z"/><path d="m8 12 3 3 5-6"/></svg>
<span>LastVN обрабатывает данные для работы сервиса. <a href="/policy" target="_blank" rel="noopener">Как мы используем данные ↗</a></span>
<button type="button" aria-label="Закрыть уведомление">×</button></aside>"""
CSS = """
#policyNotice{display:flex;align-items:center;gap:12px;padding:8px 10px 8px 20px;margin:6px auto 16px;border:1px solid var(--edge);background:var(--panel);border-radius:20px;box-shadow:var(--shadow);font-size:14px;line-height:1.55}
#policyNotice svg{color:var(--accent);flex:none}
#policyNotice button{flex:none;margin-left:auto;width:44px;border-radius:50%;font-size:25px;color:var(--muted)}
#policyNotice button:hover{background:var(--fill)}
#panel form label.policyAck{display:flex;align-items:flex-start;gap:10px;font-size:14px;line-height:1.5;text-align:left;margin:16px 0;color:var(--ink);font-weight:500;cursor:pointer}
#panel form .policyAck input[type=checkbox]{appearance:auto;flex:none;width:19px;height:19px;min-height:0;margin:1px 0;padding:0;accent-color:var(--accent);cursor:pointer}
#policyNotice a,#panel form .policyAck a{display:inline;min-height:0;color:var(--accent);text-decoration:underline;text-underline-offset:3px;padding:0;font:inherit}
@media(max-width:600px){#policyNotice{align-items:flex-start;gap:6px;font-size:13px;padding:12px 4px 12px 14px}#policyNotice svg{display:none}#policyNotice button{margin-top:-10px}}
"""
ACK = """<label class="policyAck"><input required type="checkbox" name="policy" value="read-v1"><span>Я ознакомился с <a href="/policy" target="_blank" rel="noopener">политикой обработки персональных данных</a></span></label>"""
ROUTES = """    location = /politics { return 308 https://lastvn.ru/policy; }
    location = /policy/ { return 308 https://lastvn.ru/policy; }
    location = /policy {
        root /opt/lastvn-portal;
        try_files /policy.html =404;
        default_type text/html;
        charset utf-8;
        add_header Content-Security-Policy "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'" always;
        add_header X-Content-Type-Options nosniff always;
        add_header Referrer-Policy no-referrer always;
    }
"""


def once(text,old,new):
    if new in text:
        return text
    if text.count(old)!=1:
        raise ValueError('VERSION_MISMATCH '+old[:60])
    return text.replace(old,new)


def script(js):
    anchor = ' modal.dataset.screen=s;'
    js = once(js,anchor, """ if(['login','tglogin'].includes(s)||(s==='register'&&invitation))fields='""" + ACK + """'+fields;
""" + anchor)
    anchor = "  if(dest==='telegramLogin'){"
    js = once(js,anchor,anchor+"""
   const policy=box.querySelector('input[name=policy]');
   if(!policy||!policy.reportValidity())return;""")
    js = once(js,"op:'telegram_begin',origin:location.origin","op:'telegram_begin',policy:policy.value,origin:location.origin")
    anchor = "function telegramLink(action='verify'){"
    return once(js,anchor,"""const privacyNotice=document.getElementById('policyNotice');
if(privacyNotice){
 try{privacyNotice.hidden=sessionStorage.getItem('lv-notice-v1')==='closed'}catch{}
 privacyNotice.querySelector('button').onclick=()=>{
  privacyNotice.hidden=true;
  try{sessionStorage.setItem('lv-notice-v1','closed')}catch{}
 }
}
"""+anchor)


def backend(code):
    ack = """check(data.pop('policy',None)=='read-v1','Отметьте ознакомление с политикой обработки данных.')"""
    anchor = "            if data.get('op')=='telegram_begin':"
    code=once(code,anchor,anchor+'\n                '+ack)
    anchor = "            op=data.get('op')\n            check(op!='register'"
    return once(code,anchor,"            op=data.get('op')\n            if op in ('login','tglogin'):\n                "+ack+"\n            check(op!='register'")


def page(text):
    text=once(text,'<div id="landing">','<div id="landing">'+NOTICE)
    text=once(text,'<footer><a href="#top">© LastVN</a>','<footer><a href="#top">© LastVN</a><a href="/policy">Политика обработки данных</a>')
    def digest(raw):
        return "'sha256-"+base64.b64encode(hashlib.sha256(raw.encode()).digest()).decode()+"'"
    for tag,marker,fn in [('script',' modal.dataset.screen=s;',script),('style','#panel[data-screen=login]',lambda s:s if CSS in s else s+CSS)]:
        part, = [v for v in re.findall('<'+tag+'>(.*?)</'+tag+'>',text,re.S) if marker in v]
        updated = fn(part)
        if digest(part) not in text:
            raise ValueError('UNKNOWN_CSP '+tag)
        text=text.replace(digest(part),digest(updated)).replace(part,updated)
    return text


def routes(text):
    anchor='    location = / {\n        root /opt/lastvn-portal;'
    if 'location = /policy ' in text and ROUTES not in text:
        raise ValueError('CUSTOM_POLICY_ROUTE')
    return once(text,anchor,ROUTES+anchor)
