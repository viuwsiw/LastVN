"""Export the exact managed warning404 rules without reading client data."""
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import warning404 as w


def export():
    cfg = {'outbounds':[{'protocol':'blackhole','tag':'block'}],
           'routing':{'rules':[{'outboundTag':'ru-v4','domain':['domain:ru']}]}}
    rules = json.loads(w.gateway(json.dumps(cfg).encode()))['routing']['rules'][:-1]
    web, tls, trackers = rules
    assert web['domain'] == tls['domain']
    assert set(trackers['domain']) <= set(web['domain'])
    lines = ['LastVN · Полный список фильтрации warning404', '',
             'TCP 80 → HTTP 303 на ' + w.URL,
             'TCP и UDP 443 → блокировка для всех записей.',
             'Записи [Т] также блокируются на остальных портах TCP и UDP, включая UDP 80.',
             'Записи [В] действуют только на TCP 80 и TCP/UDP 443.',
             'Зоны .ua и .укр (xn--j1amh) включают все поддомены и действуют на всех портах.',
             'Действует первое совпавшее правило. Ранее настроенные запреты и маршруты портала имеют приоритет.',
             'Проверяется видимое имя хоста. Поисковые запросы, пути страниц и содержимое не проверяются.',
             'Это список правил warning404, без системных правил шлюза и клиентского расширения.',
             '', 'Исходные ключевые выражения', ', '.join(w.WORDS)]
    for kind, title in [('domain','Домены вместе с поддоменами'),('full','Только точные адреса'),
                        ('regexp','Регулярные выражения Xray (RE2)')]:
        values = sorted(x for x in web['domain'] if x.startswith(kind+':'))
        lines += ['', title + ' ('+str(len(values))+')']
        for value in values:
            scope = '[Т]' if value in trackers['domain'] else '[В]'
            lines.append(scope+' '+value)
    lines += ['', f"Всего условий для веба: {len(web['domain'])}. Из них для остальных портов: {len(trackers['domain'])}.",
              'Условия могут пересекаться. Число условий не равно числу сайтов.',
              '', 'Источники для выборочной сверки имён',
              'https://github.com/hagezi/dns-blocklists',
              'https://github.com/ngosang/trackerslist',
              'https://github.com/blocklistproject/Lists']
    return '\n'.join(lines)+'\n'


if __name__ == '__main__':
    sys.stdout.buffer.write(export().encode('utf-8'))
