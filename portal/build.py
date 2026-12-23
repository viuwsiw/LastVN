from pathlib import Path
import sys
import base64, hashlib
root=Path(__file__).parent
control = __name__=='__main__' and sys.argv[1:]==['--control']
read=lambda name:(root/name).read_text()
s=read('portal.html')
for part in ('navigation','hero','connection','guide'):
    s=s.replace('<!--'+part+'-->', read(part+'.html'))
shared=read('public_ui.js')
ui=read('ui.js').replace('/*PUBLIC_UI*/',shared)
crypto_js=read('auth_box.js')
if control:
    crypto_js='function sealForm(form,admin){const api=payload=>requestControl(payload,admin);'+crypto_js+'return seal(form)}\n'
    ui=read('../control/account.js')+'\n'+shared+'\nroute();'
app='(()=>{'+crypto_js+ui+(read('network.js') if not control else '')+read('guide.js')+read('connection.js')+'})();'
wall=base64.b64encode((root/'glass.webp').read_bytes()).decode('ascii')
visuals='(()=>{'+(read('wallpaper.js')+read('glass.js')).replace('WALLPAPER_DATA',wall)+'})();'
s=s.replace('<!--app-->',app).replace('<!--visuals-->',visuals)
# Keep the static page self-contained on both TLS listeners.
font = base64.b64encode((root/'M.woff2').read_bytes()).decode('ascii')
face = '@font-face{font-family:M;src:url(data:font/woff2;base64,' + font + ') format("woff2");font-weight:200 800;font-display:swap}'
flags = base64.b64encode((root/'TwemojiCountryFlags.woff2').read_bytes()).decode('ascii')
face += '@font-face{font-family:Flags;src:url(data:font/woff2;base64,'+flags+') format("woff2");unicode-range:U+1F1E6-1F1FF}'
styles=read('surface.css')+'\n'+read('portal.css')
s=s.replace('<!--fonts-->','<style>'+face+'</style>')

def source_hash(text):
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode('ascii') + "'"

policy = (f"default-src 'none'; img-src 'self'; script-src {source_hash(app)} {source_hash(visuals)}; style-src {source_hash(styles)} {source_hash(face)}; "
          "font-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'")
meta = f'<meta http-equiv="Content-Security-Policy" content="{policy}"><meta name="referrer" content="no-referrer">'
s = s.replace('<!--styles-->', meta + '<style>' + styles + '</style>')
if not control:
    sys.path.insert(0, str(root.resolve()))
    import policy_ui
    s=policy_ui.page(s)
(root/('control.html' if control else 'index.html')).write_text(s)
