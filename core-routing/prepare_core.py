"""Offline-only migration. Never overwrite the source or install a candidate."""
import argparse
import copy
import json
import os
from pathlib import Path
import subprocess
import tempfile


def flatten(source):
    cfg = copy.deepcopy(source)
    for index,out in enumerate(cfg.get('outbounds',[])):
        protocol = out.get('protocol')
        opts = out.get('settings',{})
        if not isinstance(opts,dict):
            raise ValueError(f'Unsupported outbound settings at {index}')
        if not {'vnext','servers'}.intersection(opts):
            continue
        key = {'vless':'vnext','socks':'servers'}.get(protocol)
        if not key or set(opts)!={key} or not isinstance(opts[key],list) or len(opts[key])!=1:
            raise ValueError(f'Custom or multiple endpoints at {index}')
        peer = opts[key][0]
        if not isinstance(peer,dict) or set(peer)-{'address','port','users'}:
            raise ValueError(f'Unknown endpoint fields at {index}')
        users = peer.get('users',[])
        if not isinstance(users,list) or len(users)>1 or (protocol=='vless' and not users):
            raise ValueError(f'Unexpected users at {index}')
        user = users[0] if users else {}
        fields = {'email','level'} | ({'id','flow','encryption','seed','reverse'} if protocol=='vless'
                                    else {'user','pass'})
        if not isinstance(user,dict) or set(user)-fields:
            raise ValueError(f'Custom user fields at {index}')
        if protocol=='socks' and users and not user.get('user'):
            raise ValueError(f'Unsupported SOCKS credentials at {index}')
        out['settings'] = dict(address=peer['address'],port=peer['port'],**user)
    return cfg


def prepare(src, dest, cores):
    cfg = flatten(json.loads(src.read_bytes()))
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        path = Path(tmp)/'candidate.json'
        path.write_text(json.dumps(cfg,indent=2)+'\n')
        path.chmod(0o600)
        for core in cores:
            subprocess.run([core,'run','-test','-c',path],stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL,timeout=30,check=True)
        os.link(path,dest)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source',type=Path)
    parser.add_argument('destination',type=Path)
    parser.add_argument('binaries',nargs='+',type=Path)
    args=parser.parse_args()
    prepare(args.source,args.destination,args.binaries)
    print('CANDIDATE_OK')
