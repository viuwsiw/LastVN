"""Read-only DE diagnostics. No client names, tokens, or request logs in output."""
import json
import socket
import subprocess
from pathlib import Path
import sys
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import warning404 as w


def through_gateway(node, host=b'torrent.invalid'):
    # Only the reserved name or a provider's harmless test endpoint.
    client = uuid.UUID(node['settings']['clients'][0]['id']).bytes
    header = b'\x00' + client + b'\x00\x01\x00\x50\x02' + bytes([len(host)]) + host
    with socket.create_connection(('127.0.0.1', 16099), timeout=4) as sock:
        sock.settimeout(5)
        sock.sendall(header + b'GET / HTTP/1.1\r\nHost: '+host+b'\r\nConnection: close\r\n\r\n')
        with sock.makefile('rb') as reply:
            if reply.read(2) != b'\x00\x00':
                return False
            status = reply.readline(256)
            if not status.startswith(b'HTTP/1.1 303 '):
                return False
            for _ in range(32):
                line = reply.readline(1024).strip()
                if not line:
                    break
                if line.lower() == b'location: '+w.URL.encode():
                    return True
    return False


def verify_gateway(cfg, host=b'torrent.invalid'):
    nodes = [i for i in cfg['inbounds'] if str(i.get('port')) == '16099'
             and i.get('protocol') == 'vless' and i.get('listen') == '127.0.0.1']
    if len(nodes) != 1 or not through_gateway(nodes[0], host):
        raise RuntimeError('GATEWAY_HTTP_303 FAILED')
    print('GATEWAY_HTTP_303 OK' if host == b'torrent.invalid' else 'PHISHING_HTTP_303 OK')


def main():
    body = w.GW.read_bytes()
    cfg = json.loads(body)
    for service in ('nginx','lastos-limits','xray'):
        print(service, 'ACTIVE' if subprocess.run(
            ['systemctl','is-active','--quiet',service]).returncode == 0 else 'INACTIVE')
    try:
        w.probe()
        print('NGINX_REDIRECT OK')
    except RuntimeError:
        print('NGINX_REDIRECT FAILED')
    try:
        import phishing
        enabled = any(phishing.REF in r.get('domain', []) for r in cfg['routing']['rules'])
        if enabled:
            body = phishing.unfiltered(body)
            print('PHISHING_RULES OK')
        installed = w.gateway(body) == body
    except (ValueError, StopIteration, KeyError):
        print('GATEWAY_RULES UNEXPECTED')
        return
    if not installed:
        print('GATEWAY_RULES MISSING')
        return
    print('GATEWAY_RULES OK')
    nodes = [i for i in cfg['inbounds'] if str(i.get('port')) == '16099'
             and i.get('protocol') == 'vless' and i.get('listen') == '127.0.0.1']
    if len(nodes) != 1:
        print('GATEWAY_LISTENER UNKNOWN')
        return
    node = nodes[0]
    sniff = node.get('sniffing', {})
    for proto in ('http','tls','quic'):
        enabled = (sniff.get('enabled') and not sniff.get('metadataOnly')
                   and proto in sniff.get('destOverride',[]))
        print('SNIFF',proto,'ON' if enabled else 'OFF')
    try:
        ok = through_gateway(node)
    except (KeyError, IndexError, ValueError, OSError):
        ok = False
    print('GATEWAY_HTTP_303', 'OK' if ok else 'FAILED')
    if enabled:
        try:
            verify_gateway(cfg, phishing.TEST.encode('ascii'))
        except (KeyError, IndexError, ValueError, OSError, RuntimeError):
            print('PHISHING_HTTP_303 FAILED')


if __name__ == '__main__':
    main()
