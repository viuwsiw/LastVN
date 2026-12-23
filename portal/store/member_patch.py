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
    """Match the portal and shop together, leaving the port 80 redirect intact."""
    import re
    # The managed files are sequences of server blocks. Only match the
    # original static handlers, never a redirect or a proxy on another host.
    candidates=[]
    for server in re.finditer(r'(?ms)^[ \t]*server\s*\{.*?(?=^[ \t]*server\s*\{|\Z)',text):
        block=server.group()
        if not re.search(r'(?m)^\s*server_name\s+lastvn\.ru\s*;',block):
            continue
        def routes(path):
            return list(re.finditer(r'(?m)^[ \t]*location\s*=\s*('+re.escape(path)+r')\s*\{([^{}]*)\}',block))
        roots=routes('/')
        shops=routes('/shop')
        if not any(re.search(r'(?m)^\s*try_files\s+/index\.html\s+=404\s*;',r[2]) for r in roots):
            continue
        if len(roots)!=1 or len(shops)!=1 or re.search(r'(?m)^\s*location\s*=\s*/vpn\s*\{',block):
            raise ValueError('Ambiguous portal routes or /vpn already installed')
        root,shop=roots[0],shops[0]
        if not (re.search(r'(?m)^\s*root\s+/opt/lastvn-portal\s*;',root[2]) and
                re.search(r'(?m)^\s*alias\s+/opt/lastvn-portal/shop\.html\s*;',shop[2])):
            raise ValueError('Unexpected site paths')
        def rename(match,path):
            return block[match.start():match.start(1)]+path+block[match.end(1):match.end()]
        # A URI ending in / invokes nginx's index module with a file alias.
        home=re.sub(r'alias\s+/opt/lastvn-portal/shop\.html\s*;',
                    'root /opt/lastvn-portal;\n        try_files /shop.html =404;',
                    rename(shop,'/'),count=1)
        candidates.append((server.start()+root.start(),server.start()+root.end(),
                           rename(root,'/vpn')+'\n'+home))
    if len(candidates)!=1:
        raise ValueError(f'Expected one lastvn.ru portal host, found {len(candidates)}')
    start,end,replacement=candidates[0]
    return text[:start]+replacement+text[end:]
