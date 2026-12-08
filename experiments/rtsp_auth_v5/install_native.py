"""Explicit installation with native OpenWrt parity before activation."""
from pathlib import Path
import argparse,hashlib,json,os,subprocess,sys,time
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--apply',action='store_true');a=p.parse_args()
if not a.apply:p.error('--apply is required')
R=Path(__file__).resolve().parents[2];S=Path.home()/'nids-lab/physical-camera';P=Path.home()/'nids-lab/model-study/rtsp-auth-v5';B=R/'experiments/rtsp_auth_v5/results'
assert subprocess.check_output(['git','-C',str(R),'branch','--show-current'],text=True).strip()=='physical-camera-nids'
meta=json.loads((B/'metadata.json').read_text())
if meta.get('lab_qualified') is not True:raise SystemExit('Lab gate did not pass; model will not be activated')
assert meta['field_qualified']is False and meta['malicious_intent_qualified']is False
sys.path.insert(0,str(R/'deploy/auth'));from rtsp_episode import FEATURES
assert meta['features']==FEATURES
assert hashlib.sha256((B/'model.h').read_bytes()).hexdigest()==meta['model_header_sha256']
data=json.loads((P/'dataset.json').read_text());assert len(data['episodes'])==44
sdk=next((Path.home()/'medsec-lab/tools/openwrt-sdk').glob('openwrt-sdk-*'));cc=next(sdk.glob('staging_dir/toolchain-*/bin/*-openwrt-linux-musl-gcc'))
env=dict(os.environ,STAGING_DIR=str(sdk/'staging_dir/target-x86_64_musl'))
flags=['-Os','-std=c99','-Wall','-Wextra','-Werror',str(B/'scorer.c'),'-lm','-o']
subprocess.run([str(cc),*flags,str(P/'rtsp_auth_score')],env=env,check=True)
subprocess.run(['gcc',*flags,str(P/'rtsp_auth_score_host')],check=True)
ssh=['ssh','-i',str(S/'id_ed25519'),'-o','IdentitiesOnly=yes','-o','BatchMode=yes','-o','StrictHostKeyChecking=accept-new','-o','UserKnownHostsFile='+str(S/'known_hosts'),'-o','ConnectTimeout=5','-p','2223','root@127.0.0.1']
subprocess.run(ssh+['umask 077; mkdir -p /opt/medsec-auth; cat > /opt/medsec-auth/rtsp_auth_score.new; chmod 700 /opt/medsec-auth/rtsp_auth_score.new'],input=(P/'rtsp_auth_score').read_bytes(),check=True,timeout=30)
inputs=''.join(' '.join(format(float(x),'.17g')for x in e['values'])+'\n'for e in data['episodes'])
def decode(result):return [json.loads(line)for line in result.splitlines()]
native=decode(subprocess.check_output(ssh+['/opt/medsec-auth/rtsp_auth_score.new'],input=inputs,text=True,timeout=30))
host=decode(subprocess.check_output([str(P/'rtsp_auth_score_host')],input=inputs,text=True,timeout=15))
assert len(native)==len(host)==44
errors=[]
for n,h,e in zip(native,host,data['episodes']):
    assert n['model_id']==h['model_id']==meta['model_id']
    assert n['prediction']==h['prediction']
    assert abs(n['threshold']-meta['threshold'])<=1e-12
    assert list(n['features'])==FEATURES
    assert all(abs(n['features'][f]-x)<=1e-9 for f,x in zip(FEATURES,e['values']))
    error=abs(n['score']-h['score']);assert error<=1e-9;errors.append(error)
subprocess.run(ssh+['mv /opt/medsec-auth/rtsp_auth_score.new /opt/medsec-auth/rtsp_auth_score'],check=True,timeout=15)
dest=S/'rtsp-auth-v5';dest.mkdir(exist_ok=True,mode=0o700)
(dest/'metadata.json').write_text(json.dumps(meta,indent=2)+'\n');(dest/'metadata.json').chmod(0o600)
report={'model_id':meta['model_id'],'actual_openwrt_native_c':True,'rows':44,'host_native_class_parity':True,'max_native_host_score_error':max(errors),
        'binary_sha256':hashlib.sha256((P/'rtsp_auth_score').read_bytes()).hexdigest(),'binary_bytes':(P/'rtsp_auth_score').stat().st_size,
        'aggregation_runtime':'WSL: real OpenWrt gateway audit rows','inference_runtime':'OpenWrt musl native C','field_qualified':False,'automatic_blocking':False}
(B/'openwrt_parity.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))
