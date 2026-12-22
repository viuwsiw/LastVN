"""Aggregate recent DE journal records. Never echo log text or endpoints."""
from collections import Counter
import re
import subprocess

RULES = [
    ('resource', r'too many open files|out of memory|no buffer space|cannot allocate memory'),
    ('bind', r'address already in use|cannot assign requested address'),
    ('crash', r'panic:|fatal error:|segfault|traceback|failed with result'),
    ('dns', r'no such host|failed to lookup|failed to resolve|temporary failure in name resolution'),
    ('ws_upgrade', r'bad handshake|unexpected response code|failed to upgrade'),
    ('certificate', r'x509:|certificate verify failed'),
    ('reality_reject', r'reality.*(?:invalid|reject|failed to verify)'),
    ('timeout', r'timed? ?out|deadline exceeded'),
    ('refused', r'connection refused'),
    ('route', r'network is unreachable|no route to host'),
    ('reset', r'connection reset|broken pipe|unexpected eof'),
    ('deprecated', r'deprecated'),
    ('other', r'\[error\]|\[warning\]|\[crit\]|failed to'),
]


def summary(lines):
    counts = Counter()
    for line in lines:
        for name, pattern in RULES:
            if re.search(pattern, line, re.I):
                counts[name] += 1
                break
    return dict(counts)


def report():
    for unit in ('xray', 'lastos-limits', 'nginx', 'lastvn-front'):
        try:
            result = subprocess.run(
                ['journalctl', '--quiet', '--no-pager', '-o', 'cat', '--since=-30min',
                 '-n', '2000', '-u', unit + '.service'],
                capture_output=True, timeout=8, errors='replace', text=True, check=True)
        except (OSError, subprocess.SubprocessError):
            print(unit, 'JOURNAL_UNAVAILABLE')
            continue
        lines = result.stdout.splitlines()
        print(unit, 'journal_30m_sample', len(lines), summary(lines) if lines else 'NO_RECORDS')


if __name__ == '__main__':
    report()
