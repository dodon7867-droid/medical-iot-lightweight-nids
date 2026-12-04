#!/usr/bin/env python3
"""Deterministic malformed-CSV smoke test under ASan/UBSan; no network traffic."""
import argparse
import csv
import io
import json
from pathlib import Path
import random
import subprocess
import tempfile
from make_config import generate

ROOT=Path(__file__).resolve().parents[2]


def check(output):
    rng=random.Random(20261204)
    models=ROOT/'deploy/runtime/models'
    meta=json.loads((models/'meta.json').read_text())
    # Parser metadata and connection-rule inputs remain present with either schema.
    header=list(dict.fromkeys(['Src IP','Src Port','Dst IP','Dst Port','Protocol','Timestamp_us',
                              'Flow Duration','SYN Flag Cnt','Tot Fwd Pkts','Tot Bwd Pkts']+meta['features']))
    corpus=io.StringIO();writer=csv.DictWriter(corpus,fieldnames=header,lineterminator='\n')
    writer.writeheader()
    tokens=['nan','inf','-inf','1e5000','1e-5000','-1','0.5','not-a-number','',
            '9223372036854775807','9223372036854775808','0x1p20','0,1','x'*20000]
    for i in range(5000):
        row={key:0 for key in header}
        row.update({'Src IP':f'10.{(i//65536)%256}.{(i//256)%256}.{i%256}',
                    'Dst IP':'192.0.2.20','Src Port':40000+i%1000,'Dst Port':554,'Protocol':6,
                    'Timestamp_us':1700000000000000+i*1000000,'Flow Duration':1000,'SYN Flag Cnt':1,
                    'Tot Fwd Pkts':3,'Tot Bwd Pkts':2})
        if i%3:
            row[rng.choice(header)]=rng.choice(tokens)
        writer.writerow(row)
    with tempfile.TemporaryDirectory() as temp:
        folder=Path(temp)
        generate(ROOT/'deploy/runtime/alert_config.json',folder/'runtime_config.h',models/'model_bundle.c')
        subprocess.run(['gcc','-O1','-g','-Wall','-Wextra','-Werror','-fsanitize=address,undefined',
                        '-fno-omit-frame-pointer','-I',str(models),'-I',str(folder),
                        str(ROOT/'deploy/runtime/detector.c'),str(models/'model_bundle.c'),'-lm','-o',str(folder/'detector')],check=True)
        result=subprocess.run([str(folder/'detector')],input=corpus.getvalue(),text=True,
                              stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,timeout=30)
    report={'seed':20261204,'input_rows':5000,'returncode':result.returncode,
            'sanitizers':['address','undefined'],'stderr':result.stderr,
            'passed':result.returncode==0 and 'runtime error:' not in result.stderr and 'ERROR: AddressSanitizer' not in result.stderr}
    output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2))
    if not report['passed']:raise SystemExit(1)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,default=Path.home()/'nids-lab/physical-camera/results/sanitizer-smoke.json')
    check(parser.parse_args().output)
