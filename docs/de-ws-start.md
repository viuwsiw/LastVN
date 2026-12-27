# DE WS1 and WS2 startup experiment

Local Windows loopback, Python 3.15.3 and Xray 26.11.9. Run
`python -IB lab/ws_start.py /path/to/xray --count 50 --rtt 50` and repeat with
`--rtt 0`. Default feed uses synthetic names. Recorded runs used
`--snapshot LastVN-phishing-2026-12-25.txt`, a private local defanged snapshot
with four header lines and 147651 names. Never contact listed domains.
A synthetic deny.invalid entry verified block/allow in each arm. The three
external exact-name rules model lookup only, excluding warning regexes.

Each sample opens a new SOCKS connection. Time starts after SOCKS negotiation
and includes VLESS/WS setup and return of the first echo byte. The relay delays
each direction by half the requested RTT. Windows timer quantization affects
actual delay. Each row has 50 successful requests, times in ms.

| Requested RTT | Feed | ed=2048 | p50 | p95 |
|---|---|---|---:|---:|
| 50 | off | off | 127.6 | 128.6 |
| 50 | on | off | 127.6 | 128.3 |
| 50 | on | on | 63.2 | 64.4 |
| 50 | off | on | 63.0 | 64.1 |
| 0 | off | off | 2.8 | 3.7 |
| 0 | on | off | 2.9 | 3.7 |
| 0 | on | on | 2.8 | 3.8 |
| 0 | off | on | 2.7 | 3.7 |

No evidence of a large steady lookup penalty in this experiment. Keep protection.
The observed improvement concerns new connections. Longer freezes remain unexplained.
No real DE traffic, TLS, nginx, DNS lookup, LastOS meter, client app, concurrent load,
feed reload or CPU pressure included. The two profiles share the tested transport.
This experiment does not compare the complete production paths.

Lab candidate in ws_candidate.py processes copies of already verified INCY documents
only. No production hook. Test in lab with python -B -m unittest test_ws_candidate.
Before any rollout verify INCY import, both actual nginx TLS paths and header handling,
check that early data headers containing credentials cannot enter logs, confirm
Stable and existing approvals, then compare cold starts under load. Revert by
discarding the trial copy. No changes to the deployment branch or live service.
