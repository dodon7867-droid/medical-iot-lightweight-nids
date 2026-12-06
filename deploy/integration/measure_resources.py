"""Bounded actual KIT resource sampling and fixture enqueue-to-nft latency, not ML accuracy."""
from pathlib import Path
import argparse,hashlib,json,re,statistics,subprocess,time
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--state',type=Path,default=Path.home()/'nids-lab/wbs9-integration');p.add_argument('--seconds',type=int,default=90);p.add_argument('--output',type=Path);a=p.parse_args();assert 30<=a.seconds<=600
S=a.state;ssh=json.loads((S/'ssh.json').read_text());R=Path(__file__).resolve().parents[2]
def remote(script,timeout=20):return subprocess.run(ssh+['sh -s'],input=script,text=True,capture_output=True,timeout=timeout,check=True).stdout
remote('set -eu\ntest ! -e /sys/class/net/eth6\nip -o -4 addr show eth2 | grep -q 10.0.30.1/\n/etc/init.d/nids-response running\n/etc/init.d/nids-profile running')
script=r'''set -eu
! pidof flow_extractor >/dev/null
work=/tmp/nids-resource-study
mkdir -p "$work"
NIDS_RESPONSE_MODE=observe sh /opt/nids-detector/run_response_pipeline.sh eth0 eth1 eth2 eth3 eth4 >"$work/verdicts.jsonl" 2>"$work/native.log" &
observer=$!
sleep 2
set -- $(pidof flow_extractor);test "$#" = 1;extractor=$1
test "$(readlink /proc/$extractor/exe)" = /opt/nids-detector/flow_extractor
trap 'kill -TERM "$extractor" 2>/dev/null || true' EXIT
echo 't,total,idle,available_kib,role,pid,ticks,rss_kib,hwm_kib' >"$work/samples.csv"
i=0
while [ "$i" -le SAMPLES ]; do
 t=$(cut -d' ' -f1 /proc/uptime)
 sys=$(awk '/^cpu /{t=0;for(i=2;i<=9;i++)t+=$i;print t","$5+$6}' /proc/stat)
 mem=$(awk '/MemAvailable/{print $2}' /proc/meminfo)
 for role in flow_extractor detector controller profile; do
  case "$role" in
   flow_extractor|detector) pid=$(pidof "$role");;
   *) pid='';for candidate in $(pidof ucode);do if tr '\0' ' ' </proc/$candidate/cmdline | grep -q "/$role.uc";then pid=$candidate;break;fi;done;;
  esac
  [ -n "$pid" ] || exit 3
  ticks=$(awk '{print $14+$15}' /proc/$pid/stat)
  rss=$(awk '/^VmRSS:/{print $2}' /proc/$pid/status)
  hwm=$(awk '/^VmHWM:/{print $2}' /proc/$pid/status)
  echo "$t,$sys,$mem,$role,$pid,$ticks,$rss,$hwm" >>"$work/samples.csv"
 done
 i=$((i+1));[ "$i" -gt SAMPLES ] || sleep 2
done
kill -TERM "$extractor"
wait "$observer"
trap - EXIT
'''.replace('SAMPLES',str(a.seconds//2))
print('Sampling actual KIT extractor, detector, response and profile for '+str(a.seconds)+' seconds...',flush=True)
assert not json.loads(remote('cat /tmp/nids/state.json'))['held'], 'Begin only with an empty isolated KIT block state'
remote(script,timeout=a.seconds+60)
import csv,io
rows=list(csv.DictReader(io.StringIO(remote('cat /tmp/nids-resource-study/samples.csv'))))
summary={}
for role in ['flow_extractor','detector','controller','profile']:
    samples=[r for r in rows if r['role']==role];first,last=samples[0],samples[-1];total=float(last['total'])-float(first['total'])
    summary[role]={'samples':len(samples),'rss_kib_max':max(int(r['rss_kib']) for r in samples),'hwm_kib_max':max(int(r['hwm_kib'])for r in samples),'cpu_percent_of_one_guest_vcpu':100*(float(last['ticks'])-float(first['ticks']))/total}
first,last=rows[0],rows[-1];total=float(last['total'])-float(first['total']);cpu=100*(1-(float(last['idle'])-float(first['idle']))/total)
latencies=[]
for i in range(3):
    base={'ts':int(time.time()),'src':'203.0.113.80','dst':'10.0.30.21','dport':21,'proto':6,'why':{'resource_latency_fixture':i+1}}
    data='\n'.join(json.dumps({**base,'label':label}) for label in ['Benign','Recon','Recon'])+'\n'
    started=time.monotonic();remote("cat <<'ROWS' | /opt/nids-response/responder\n"+data+'ROWS\n')
    try:
        while True:
            r=subprocess.run(ssh+["nft get element inet nids blocklist '{ 203.0.113.80 }'"],capture_output=True,timeout=5)
            if not r.returncode:break
            if time.monotonic()-started>10:raise RuntimeError('No fixture block readback')
            time.sleep(.1)
        latencies.append((time.monotonic()-started)*1000)
    finally:
        remote('printf \'%s\\n\' \'{"op":"release","ip":"203.0.113.80"}\' | /opt/nids-response/responder');time.sleep(1.2)
raw=remote('cat /tmp/nids-resource-study/verdicts.jsonl');native=remote('cat /tmp/nids-resource-study/native.log');(S/'resource_native.log').write_text(native)
report={'scope':'Actual dedicated KIT VM; observed diagnostic workload, not worst-case throughput or independent ML accuracy','sample_seconds_observed':float(last['t'])-float(first['t']),'guest_vcpus':1,'guest_assigned_mib':128,'guest_cpu_percent_including_sampling':cpu,'mem_available_kib_min':min(int(r['available_kib'])for r in rows),'processes':summary,'native_flow_verdicts':len(raw.splitlines()),'fixture_enqueue_to_nft_readback_ms':latencies,'fixture_latency_includes':['SSH enqueue/readback transport','controller queue/tick','nft installation'],'does_not_measure':'packet-to-Flow-completion or real ML attack detection latency','capture_diagnostics':native[-7000:],'response_source_sha256':json.loads((R/'deploy/response/SOURCE_MANIFEST.json').read_text())['sha256'],'sample_overhead_included':True,'recorded_at_unix':time.time()}
matches=re.findall(r'eth\d+: observed=\d+ recv=(\d+) drop=(\d+) ifdrop=(\d+)',native)
received=sum(int(x[0])for x in matches);dropped=sum(int(x[1])for x in matches)
report.update(pcap_received=received,pcap_dropped=dropped,pcap_drop_fraction=dropped/received if received else None,capture_quality_qualified=False)
if a.output:
    a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(report,indent=2)+'\n')
(S/'resources.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps({k:report[k]for k in ['sample_seconds_observed','guest_cpu_percent_including_sampling','mem_available_kib_min','native_flow_verdicts','fixture_enqueue_to_nft_readback_ms']}),flush=True)
