#!/usr/bin/env python3
"""Compile the existing alert configuration into a bounded native state machine."""
import hashlib
import ipaddress
import itertools
import json
from pathlib import Path
import sys


def networks(value):
    if value in (None,'*'):
        return [(0,0)]
    result=[]
    for item in value if isinstance(value,list) else [value]:
        network=ipaddress.IPv4Network(item,strict=False)
        result.append((int(network.network_address),int(network.netmask)))
    return result


def integers(value,maximum):
    if value in (None,'*'):return [-1]
    values=value if isinstance(value,list) else [value]
    if any(type(v) is not int or not 0<=v<=maximum for v in values):
        raise ValueError('Invalid numeric allowlist')
    return values


def generate(config,destination,model=None):
    raw=Path(config).read_bytes()
    data=json.loads(raw)
    k,m,minutes=(int(data['streak_k']),int(data['group_min_flows']),int(data['group_minutes']))
    if not (1<=k<=32 and 1<=m<=16 and 1<=minutes<=1440):
        raise ValueError('Unsupported alert settings')
    rows=[]
    for rule in data.get('allowlist',[]):
        for src,dst,port,proto in itertools.product(networks(rule.get('src')),networks(rule.get('dst')),
                                                   integers(rule.get('dport'),65535),integers(rule.get('proto'),255)):
            rows.append('{'+f'{src[0]}u,{src[1]}u,{dst[0]}u,{dst[1]}u,{port},{proto}'+'}')
    header=f'''#ifndef MEDSEC_RUNTIME_CONFIG_H
#define MEDSEC_RUNTIME_CONFIG_H
#define ALERT_STREAK_K {k}
#define ALERT_GROUP_M {m}
#define ALERT_WINDOW_SECONDS {minutes*60}
#define ALERT_CONFIG_ID "{hashlib.sha256(raw).hexdigest()[:16]}"
#define MODEL_BUNDLE_ID "{hashlib.sha256(Path(model).read_bytes()).hexdigest() if model else 'unbound-test-fixture'}"
typedef struct {{ unsigned src,src_mask,dst,dst_mask; int port,proto; }} AllowRule;
static const AllowRule allow_rules[] = {{ {','.join(rows) if rows else '{0,0,0,0,-1,-1}'} }};
#define ALLOW_RULE_COUNT {len(rows)}
#endif
'''
    Path(destination).write_text(header)


if __name__=='__main__':
    generate(sys.argv[1],sys.argv[2],sys.argv[3] if len(sys.argv)>3 else None)
