"""Small integration points for a live portal with local upgrades."""
def once(text,old,new):
    if text.count(old)!=1:
        raise ValueError('Unexpected portal version near '+old[:38])
    return text.replace(old,new)


def portal(text):
    text=once(text,'        key = browser = None','        shop_cookie = None\n        key = browser = None')
    text=once(text,"            if data.get('op')=='shop_order':","""            status=200
            if data.get('op') in ('store_key','store_member','store_sealed'):
                check(not PUBLIC_ONLY and self.headers.get('Origin')=='https://lastvn.ru')
                from store import storefront
                result,status,shop_cookie=storefront.handle(sys.modules[__name__],data,cookies,self.headers.get('X-Real-IP','local'))
            elif data.get('op')=='shop_order':""")
    text=once(text,"result=tg.store.submit(sys.modules[__name__],tg,db,data,self.headers.get('X-Real-IP','local'))",
        "result=tg.store.submit(sys.modules[__name__],tg,db,data,self.headers.get('X-Real-IP','local'),cookies)")
    text=once(text,'            status = 200\n        except Problem as exc:', '        except Problem as exc:')
    return once(text,'        if browser:\n            self.send_header',"""        if shop_cookie:
            name,value,ttl=shop_cookie
            self.send_header('Set-Cookie',f'{name}={value}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={ttl}')
        if browser:
            self.send_header""")


def telegram(text):
    return once(text,'        dispatch(a,db,uid,action,cb,msg)',"""        from store import storefront
        if not storefront.telegram(a,action,cb,msg,uid):
            dispatch(a,db,uid,action,cb,msg)""")


def orders(text):
    text=once(text,'def submit(a,bot,db,data,ip):','def submit(a,bot,db,data,ip,cookies=None):')
    return once(text,'        records.save(db,oid,ts,data)',"""        records.save(db,oid,ts,data)
        if cookies:
            from . import storefront
            storefront.attach(db,cookies,oid,sku)""")


def nginx(text):
    import re
    if 'location = /vpn ' in text or 'server_name lastvn.ru;' not in text:
        raise ValueError('Unexpected host or existing VPN route')
    root,=re.findall(r'location = / \{[^{}]*\}',text)
    shop,=re.findall(r'location = /shop \{[^{}]*\}',text)
    if '/index.html' not in root or '/shop.html' not in shop:
        raise ValueError('Unexpected site paths')
    return once(text,root,root.replace('location = / {','location = /vpn {')+
                '\n    '+shop.replace('location = /shop {','location = / {'))
