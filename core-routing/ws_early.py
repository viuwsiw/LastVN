"""Transform only approved INCY JSON after Stable verification."""
from copy import deepcopy
import json


def early_path(path):
    if path.startswith('/') and '?' not in path and '#' not in path:
        return path + '?ed=2048'
    return path


def early_data(docs):
    trial = deepcopy(docs)
    ports = {'LastVN | 🇩🇪 WebSocket 1 ⚡⚡': (19450,),
             'LastVN | 🇩🇪 WebSocket 2 ⚡⚡': (443,19443),
             'LastVN | 🇩🇪 WebSocket 2 ⚡⚡ (AdBlock YT)': (443,19443)}
    for doc in trial:
        allowed = ports.get(doc.get('remarks'))
        if not allowed or len(doc.get('outbounds', [])) != 1:
            continue
        out = doc['outbounds'][0]
        stream = out.get('streamSettings', {})
        if (out.get('protocol') != 'vless' or out.get('settings', {}).get('port') not in allowed
                or stream.get('network') != 'ws' or stream.get('security') != 'tls'):
            continue
        ws = stream.get('wsSettings', {})
        path = ws.get('path', '')
        if path:
            ws['path'] = early_path(path)
    return trial


def ws_early_payload(candidate):
    return json.dumps(early_data(json.loads(candidate)), sort_keys=True, separators=(',', ':')).encode()
