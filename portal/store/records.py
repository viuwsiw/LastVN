"""Order-bound consent receipts. No dependence on current texts during export."""
import csv
import hashlib
import io
import json
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).parent
LABELS = {
    'consent': 'Даю согласие на обработку персональных данных.',
    'terms': 'Принимаю условия оказания услуг и оферту',
    'register': 'Зарегистрировать аккаунт на эту почту',
}
FILES = {'terms': 'offer.txt', 'consent': 'consent.txt'}
TEXTS = {k: (ROOT / f).read_text(encoding='utf-8') for k, f in FILES.items()}

def digest(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()

def version(labels, texts):
    return digest(json.dumps([labels, texts], sort_keys=True, ensure_ascii=False))

VERSION = version(LABELS, TEXTS)
SCHEMA = """
CREATE TABLE IF NOT EXISTS shop_receipts(
 oid TEXT PRIMARY KEY REFERENCES shop_orders(id) ON DELETE CASCADE,
 receipt TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS shop_receipts_cleanup AFTER DELETE ON shop_orders
BEGIN DELETE FROM shop_receipts WHERE oid=OLD.id; END;
"""

def stamp(ts):
    return datetime.fromtimestamp(ts, timezone.utc).isoformat() if ts is not None else None

def save(db, oid, ts, data):
    checks = {}
    for key, label in LABELS.items():
        applicable = key != 'register' or data['account'] == 'new'
        expected = 'yes' if key == 'register' else VERSION
        checks[key] = dict(label=label, applicable=applicable,
                           checked=data[key] == expected if applicable else None)
        if key in FILES:
            checks[key].update(file=FILES[key], sha256=digest(TEXTS[key]))
    record = dict(version=VERSION, received=stamp(ts), checks=checks, documents=TEXTS)
    db.execute('INSERT INTO shop_receipts(oid,receipt) VALUES(?,?)',
               (oid, json.dumps(record, ensure_ascii=False)))

def export(db, order):
    row = db.execute('SELECT receipt FROM shop_receipts WHERE oid=?',(order['id'],)).fetchone()
    if not row:
        return None
    data = json.loads(row['receipt'])
    labels = {key: item['label'] for key,item in data['checks'].items()}
    if not (version(labels,data['documents']) == data['version'] == order['terms'] == order['consent']):
        raise ValueError('Receipt version mismatch')
    data['order'] = {k: order[k] for k in ('id','sku','label','amount','account','email','uid')}
    data['telegram_confirmed'] = stamp(order['claimed'])
    csv_text = io.StringIO(newline='')
    writer = csv.writer(csv_text,delimiter=';')
    writer.writerow(['Заказ','Услуга','Тип аккаунта','Почта','Telegram ID','Принято сервером (UTC)',
                     'Подтверждено в боте (UTC)','Условие','Отметка','SHA-256 документа'])
    for item in data['checks'].values():
        result = {True:'Да', False:'Нет', None:'Не применимо'}[item['checked']]
        email = order['email']
        if email.startswith(('=','+','-','@')):
            email = "'" + email
        writer.writerow([order['id'],order['label'],order['account'],email,order['uid'],
                         data['received'],data['telegram_confirmed'],item['label'],result,item.get('sha256','')])
    output = io.BytesIO()
    with zipfile.ZipFile(output,'w',zipfile.ZIP_DEFLATED) as z:
        z.writestr('consents.csv',csv_text.getvalue().encode('utf-8-sig'))
        z.writestr('receipt.json',json.dumps(data,ensure_ascii=False,indent=2))
        for key,text in data['documents'].items():
            if digest(text) != data['checks'][key]['sha256']:
                raise ValueError('Document hash mismatch')
            z.writestr(FILES[key],text)
    return output.getvalue()
