"""Generate a private runtime copy on each service start. Never write the LastOS source."""
import json
import os
import sys
from pathlib import Path


def adapt(config):
    nodes = [i for i in config['inbounds'] if str(i.get('port')) == '443']
    if len(nodes) != 1 or nodes[0].get('protocol') != 'vless':
        raise ValueError('Expected one LastOS VLESS listener on 443')
    node = nodes[0]
    settings = node['streamSettings']
    if settings.get('security') != 'reality':
        raise ValueError('Unexpected TLS configuration')
    names = settings['realitySettings']['serverNames']
    if any(n.lower() == '92-243-74-67.sslip.io' for n in names):
        raise ValueError('Hostname already used by existing clients')
    node.update(listen='127.0.0.1', port=29443)
    return config


if __name__ == '__main__':
    data = adapt(json.loads(Path(sys.argv[1]).read_bytes()))
    os.umask(0o077)
    output = Path('/run/lastvn-front-config/config.json')
    output.write_text(json.dumps(data))
    os.execv('/usr/local/bin/xray', ['xray','run','-c',str(output)])
