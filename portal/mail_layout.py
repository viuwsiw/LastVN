"""Plain text fallback and inline HTML, without attachments or tracking."""
from html import escape

def decorate(msg):
    if msg.get_content_type()!='text/plain' or not str(msg['Subject']).startswith('LastVN · Код для '):
        return
    title=escape(str(msg['Subject']).split(' · ',1)[1])
    body=escape(msg.get_content().strip()).replace('\n','<br>')
    msg.add_alternative(f"""<!doctype html><html lang="ru"><body style="margin:0;background:#f4f4f5;padding:30px 12px;font:16px Arial,sans-serif;color:#18181b">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:white;max-width:520px;margin:auto;border-radius:20px;overflow:hidden">
<tr><td style="background:#090909;color:white;padding:22px 28px;font-size:23px;border-radius:20px 20px 0 0">
<img src="https://raw.githubusercontent.com/viuwsiw/LastVN/0e97babb46fc8d1713c9811df1594b9e517f2003/assets/logo.png" width="52" height="52" alt="" style="vertical-align:middle"> <b>LastVN</b></td></tr>
<tr><td style="padding:28px"><h1 style="font-size:22px;margin:0 0 18px">{title}</h1>
<p style="line-height:1.6">{body}</p><p style="border-top:1px solid #eee;margin:24px 0 0;padding-top:18px;font-size:13px;color:#666">Служба поддержки LastVN</p>
</td></tr></table></body></html>""",subtype='html')
