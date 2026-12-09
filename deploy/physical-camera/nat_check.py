#!/usr/bin/env python3
"""Compare a private extractor audit with independent per-client tcpdump captures."""
from collections import Counter
import csv
import ipaddress
import json
from pathlib import Path
import re
import struct

CAMERA='192.168.219.184'
CLIENTS={'10.0.40.10','203.0.113.50'}


def packets(path):
    result=[]
    with path.open('rb') as stream:
        global_header=stream.read(24)
        assert len(global_header)==24,'Missing PCAP header'
        magic=global_header[:4]
        formats={b'\xd4\xc3\xb2\xa1':('<',1),b'\xa1\xb2\xc3\xd4':('>',1),
                 b'\x4d\x3c\xb2\xa1':('<',1000),b'\xa1\xb2\x3c\x4d':('>',1000)}
        order,unit=formats[magic]
        assert struct.unpack(order+'HHIIII',global_header[4:])[-1]==1,'Ethernet PCAP required'
        while header:=stream.read(16):
            assert len(header)==16,'Truncated PCAP record'
            seconds,fraction,captured,length=struct.unpack(order+'IIII',header)
            assert captured<=65535 and captured<=length,'Invalid PCAP lengths'
            data=stream.read(captured);assert len(data)==captured,'Truncated packet'
            if len(data)<34 or data[12:14]!=b'\x08\x00':continue
            ihl=(data[14]&15)*4;total=int.from_bytes(data[16:18],'big');protocol=data[23]
            if protocol not in (6,17):continue
            offset=14+ihl;assert len(data)>=offset+8
            src=str(ipaddress.IPv4Address(data[26:30]));dst=str(ipaddress.IPv4Address(data[30:34]))
            sport,dport=struct.unpack('!HH',data[offset:offset+4])
            transport=(data[offset+12]>>4)*4 if protocol==6 else 8
            flags=data[offset+13] if protocol==6 else 0
            result.append({'ts':seconds*1000000+fraction//unit,'tuple':(src,sport,dst,dport,protocol),
                           'signature':(length,captured,data),'ip_len':total,'payload':total-ihl-transport,'flags':flags})
    return result


def camera_packets(rows,camera=CAMERA):return [p for p in rows if camera in (p['tuple'][0],p['tuple'][2]) and p['tuple'][4]==6]


def check(folder,camera=CAMERA):
    native=camera_packets(packets(folder/'extractor.pcap'),camera)
    baseline=camera_packets(packets(folder/'admin.pcap')+packets(folder/'remote.pcap'),camera)
    report={'native_camera_packets':len(native),'reference_camera_packets':len(baseline)}
    try:
        log=(folder/'extractor.log').read_text()
        report['extractor_drops']=sum(map(int,re.findall(r'\bdrop=(\d+)',log)))
        report['reference_drops']=sum(int(re.search(r'(\d+) packets dropped by kernel',(folder/(role+'.log')).read_text())[1]) for role in ('admin','remote'))
        assert report['extractor_drops']==report['reference_drops']==0,'Capture drop invalidates comparison'
        assert native and baseline,'No camera packets observed'
        native_counts=Counter(p['signature'] for p in native)
        reference_counts=Counter(p['signature'] for p in baseline)
        report['unmatched_or_duplicate_native_packets']=sum((native_counts-reference_counts).values())
        low=min(p['ts'] for p in native)+1000000;high=max(p['ts'] for p in native)-1000000
        interior_native=Counter(p['signature'] for p in native if low<=p['ts']<=high)
        interior_reference=Counter(p['signature'] for p in baseline if low<=p['ts']<=high)
        report['interior_missing']=sum((interior_reference-interior_native).values())
        report['interior_extra']=sum((interior_native-interior_reference).values())
        assert report['unmatched_or_duplicate_native_packets']==0,'Native packet not in independent capture'
        assert report['interior_missing']==report['interior_extra']==0,'Interior packet sets differ'
        report['maximum_camera_ipv4_length']=max(p['ip_len'] for p in native)
        assert report['maximum_camera_ipv4_length']<=1500,'Offload aggregation exceeds interface MTU'
        rows=list(csv.DictReader((folder/'flows.csv').open()))
        selected=[r for r in rows if r['Src IP'] in CLIENTS and r['Dst IP']==camera and r['Dst Port']=='554']
        report['flows']=[]
        for row in selected:
            key=(row['Src IP'],int(row['Src Port']),row['Dst IP'],int(row['Dst Port']),int(row['Protocol']))
            reverse=(key[2],key[3],key[0],key[1],key[4])
            fwd=[p for p in native if p['tuple']==key];bwd=[p for p in native if p['tuple']==reverse]
            observed={'src':key[0],'sport':key[1],'dst':key[2],'dport':key[3],
                      'forward_packets':len(fwd),'backward_packets':len(bwd),
                      'forward_payload_bytes':sum(p['payload'] for p in fwd),
                      'backward_payload_bytes':sum(p['payload'] for p in bwd),
                      'syn_flags':sum(bool(p['flags']&2) for p in fwd+bwd)}
            for column,expected in [('Tot Fwd Pkts',observed['forward_packets']),('Tot Bwd Pkts',observed['backward_packets']),
                                    ('TotLen Fwd Pkts',observed['forward_payload_bytes']),('TotLen Bwd Pkts',observed['backward_payload_bytes']),
                                    ('SYN Flag Cnt',observed['syn_flags'])]:
                assert float(row[column])==expected,'CSV metric differs from independent packet arithmetic: '+column
            report['flows'].append(observed)
        assert {f['src'] for f in report['flows']}==CLIENTS,'Original client tuple missing after NAT'
        assert all(f['backward_payload_bytes']>100000 and f['syn_flags']>=2 for f in report['flows']),'Video data/handshake not captured bidirectionally'
        report['passed']=True
    except Exception as error:report['passed']=False;report['error']=str(error)
    (folder/'nat_summary.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2))
    if not report['passed']:raise SystemExit(1)


if __name__=='__main__':
    state=Path.home()/'nids-lab/physical-camera'
    check(Path((state/'latest_nat_audit').read_text().strip()))
