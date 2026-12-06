from pathlib import Path
import importlib.util,json,os,subprocess,time
import argparse
p=argparse.ArgumentParser(description='Prepare and start isolated WBS9 KIT clones; never modifies original images')
p.add_argument('--apply',action='store_true');p.add_argument('--state',type=Path,default=Path.home()/'nids-lab/wbs9-integration');p.add_argument('--kit-dir',type=Path,default=Path.home()/'nids-lab/lab-v1');p.add_argument('--sdk-dir',type=Path)
a=p.parse_args()
if not a.apply:p.error('--apply is required: this creates dedicated cloned disks, starts four VMs and installs automatic KIT response')
R=Path(__file__).resolve().parents[2];S=a.state;S.mkdir(parents=True,exist_ok=True);S.chmod(0o700)
sdk=a.sdk_dir or next((Path.home()/'medsec-lab/tools/openwrt-sdk').glob('openwrt-sdk-*'));cc=next(sdk.glob('staging_dir/toolchain-*/bin/*-openwrt-linux-musl-gcc'));st=sdk/'staging_dir/target-x86_64_musl'
env=dict(os.environ,CC=str(cc),STAGING_DIR=str(st),OUTPUT_DIR=str(S/'build'),CFLAGS='-Os -Wall -Wextra -Werror',CPPFLAGS='-I'+str(st/'usr/include'),LDFLAGS='-L'+str(st/'usr/lib'))
subprocess.run(['bash',str(R/'deploy/integration/build_response.sh')],env=env,check=True)
key=S/'id_ed25519'
if not key.exists():subprocess.run(['ssh-keygen','-q','-t','ed25519','-N','','-f',str(key)],check=True)
spec=importlib.util.spec_from_file_location('prepare',R/'deploy/lab/prepare_test_disk.py');mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
kit=a.kit_dir;run=S/'run';run.mkdir(exist_ok=True)
roles={'router':(128,None,None),'camera':(192,10003,'52:54:00:00:30:21'),'admin':(192,10001,'52:54:00:00:40:10'),'remote':(192,10002,'52:54:00:00:71:50')}
for role,(mem,port,mac) in roles.items():
    disk=S/(role+'.raw')
    if not disk.exists():
        payload=S/(role+'.start')
        if role!='router':
            payload.write_text('#!/bin/sh\n'+('exit 0\n' if role=='camera' else '(while true; do if nc -z -w 2 10.0.30.21 21; then echo "PROBE '+role+' OPEN $(date +%s)"; else echo "PROBE '+role+' DENIED $(date +%s)"; fi; sleep 10; done) >> /dev/ttyS0 2>&1 &\nexit 0\n'))
        mod.prepare(kit/('openwrt.img' if role=='router' else role+'.qcow2'),disk,role,key.with_suffix('.pub') if role=='router' else payload)
    pidfile=run/(role+'.pid')
    if pidfile.exists():
        try:
            args=(Path('/proc')/pidfile.read_text().strip()/'cmdline').read_bytes()
            if ('medsec-wbs9-'+role).encode() in args:continue
        except FileNotFoundError:pass
    net=[]
    if role=='router':
        for i,name in enumerate(['admin','wan','cctv','clinic','monitor']):
            net+=['-netdev',f'socket,id={name},mcast=230.0.0.3:{10001+i},localaddr=127.0.0.1','-device',f'e1000,netdev={name},mac=52:54:00:aa:00:{i+1:02d}']
        net+=['-netdev','user,id=mgmt,restrict=on,ipv6=off,hostfwd=tcp:127.0.0.1:2224-:22,hostfwd=tcp:127.0.0.1:8082-:80','-device','e1000,netdev=mgmt,mac=52:54:00:aa:00:06']
    else:net=['-netdev',f'socket,id=n0,mcast=230.0.0.3:{port},localaddr=127.0.0.1','-device',f'e1000,netdev=n0,mac={mac}']
    accel=['-enable-kvm'] if os.access('/dev/kvm',os.W_OK) else ['-accel','tcg']
    cmd=['qemu-system-x86_64','-name','medsec-wbs9-'+role]+accel+['-m',str(mem),'-smp','1','-display','none','-daemonize','-pidfile',str(pidfile),'-chardev',f'socket,id=serial,path={run}/{role}.sock,server=on,wait=off,logfile={S}/{role}.serial.log,logappend=on','-serial','chardev:serial','-monitor',f'unix:{run}/{role}.mon,server=on,wait=off','-drive',f'file={disk},format=raw']+net
    subprocess.run(cmd,check=True)
ssh=['ssh','-i',str(key),'-o','IdentitiesOnly=yes','-o','BatchMode=yes','-o','StrictHostKeyChecking=accept-new','-o','UserKnownHostsFile='+str(S/'known_hosts'),'-o','ConnectTimeout=3','-p','2224','root@127.0.0.1']
(S/'ssh.json').write_text(json.dumps(ssh));(S/'ssh.json').chmod(0o600)
for _ in range(60):
    if subprocess.run(ssh+['true'],capture_output=True).returncode==0:break
    time.sleep(2)
else:raise RuntimeError('Dedicated kit VM SSH readiness timeout')
env=dict(os.environ,NIDS_SSH_KEY=str(key),NIDS_KNOWN_HOSTS=str(S/'known_hosts'))
subprocess.run(['bash',str(R/'deploy/response/install.sh'),'root@127.0.0.1','2224'],env=env,check=True)
print('Dedicated KIT router: response/profile installed, isolated multicast and disks, SSH2224; main and physical profiles untouched')
