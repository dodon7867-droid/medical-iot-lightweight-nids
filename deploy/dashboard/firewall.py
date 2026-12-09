"""Narrow, explicit-approval firewall adapter for the physical camera lab."""
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import time

TABLE='medsec_hitl'
SIGNATURE='MedSec local HITL auth v2'


class PolicyError(ValueError):
    pass


class Policy:
    def __init__(self,camera):
        self.camera=str(ipaddress.IPv4Address(camera))
        self.sources={'203.0.113.7','203.0.113.50','203.0.113.80'}

    def validate(self,event,ttl=300):
        try:
            src=str(ipaddress.IPv4Address(event['src']))
            dst=str(ipaddress.IPv4Address(event['dst']))
        except (KeyError,ValueError):
            raise PolicyError('유효한 통신 대상이 필요합니다.') from None
        if src not in self.sources or dst!=self.camera or event.get('dport')!=554 or event.get('proto')!=6:
            raise PolicyError('시험 수신자의 카메라 TCP 554 통신만 조치할 수 있습니다.')
        if type(ttl) is not int or not 5<=ttl<=600:
            raise PolicyError('차단 시간은 5~600초여야 합니다.')
        return src,dst,ttl


class Firewall:
    def __init__(self,state,camera,persistent=False):
        self.state=Path(state)
        self.policy=Policy(camera)
        self.lock=threading.RLock()
        self.created=False
        self.control_directory=None
        self.ssh=['ssh','-i',str(self.state/'id_ed25519'),'-o','IdentitiesOnly=yes','-o','BatchMode=yes',
                  '-o','StrictHostKeyChecking=accept-new','-o',f'UserKnownHostsFile={self.state/"known_hosts"}',
                  '-o','ConnectTimeout=4','-p',os.environ.get('MGMT_SSH','2223'),'root@127.0.0.1']
        if persistent:
            # One private, bounded-lifetime transport avoids a fresh key exchange
            # for every two-second readback. It never retries a mutation.
            self.control_directory=tempfile.TemporaryDirectory(prefix='medsec-ssh-')
            control=str(Path(self.control_directory.name)/'mux')
            self.ssh[-1:-1]=['-o','ControlMaster=no','-o','ControlPersist=30','-o',f'ControlPath={control}']

    def ensure_transport(self):
        if self.control_directory is None:return
        if (Path(self.control_directory.name)/'mux').exists():return
        master=[v.replace('ControlMaster=no','ControlMaster=yes') for v in self.ssh[:-1]]
        # Start the master independently: a daemon inheriting a PIPE can keep
        # communicate() waiting after a successful remote command has exited.
        result=subprocess.run(master+['-M','-N','-f',self.ssh[-1]],
                              stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=8)
        if result.returncode:raise RuntimeError('SSH transport preparation failed')

    def close_transport(self):
        if self.control_directory is None:return
        try:
            subprocess.run(self.ssh[:-1]+['-O','exit',self.ssh[-1]],
                           timeout=3,capture_output=True,check=False)
        except (OSError,subprocess.TimeoutExpired):pass
        finally:
            self.control_directory.cleanup()
            self.control_directory=None

    def remote(self,script,retry_read=False):
        for attempt in range(2 if retry_read else 1):
            try:
                self.ensure_transport()
                result=subprocess.run(self.ssh+['sh -s'],input=script,text=True,capture_output=True,timeout=12)
                if not result.returncode:return result.stdout
                failure={'returncode':result.returncode,'stderr':result.stderr[:2048]}
            except subprocess.TimeoutExpired:
                failure={'returncode':None,'stderr':'SSH request timed out'}
            # Private transport diagnostics contain no RTSP credential or API token.
            try:
                path=self.state/'console/firewall_errors.jsonl'
                path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
                if path.exists() and path.stat().st_size>1024*1024:
                    os.replace(path,path.with_suffix('.previous.jsonl'))
                with path.open('a') as target:
                    target.write(json.dumps({'at':time.time(),'read_only':retry_read,'attempt':attempt,**failure})+'\n')
                path.chmod(0o600)
            except OSError:pass
            if retry_read and attempt==0:time.sleep(0.1)
        raise RuntimeError('공유기 방화벽 요청이 실패했습니다.')

    def snapshot(self):
        listing=json.loads(self.remote('nft -j list tables',retry_read=True))['nftables']
        if not any(x.get('table',{}).get('family')=='inet' and x.get('table',{}).get('name')==TABLE for x in listing):
            return None
        data=json.loads(self.remote(f'nft -j list table inet {TABLE}',retry_read=True))['nftables']
        table=next((x['table'] for x in data if 'table' in x),{})
        if table.get('comment')!=SIGNATURE:
            raise PolicyError('이름이 같은 다른 방화벽 테이블이 있어 중단했습니다.')
        definition=next((x['set'] for x in data if x.get('set',{}).get('name')=='blocked_connections'),{})
        chain=next((x['chain'] for x in data if x.get('chain',{}).get('name')=='forward'),{})
        clients=next((x['set'] for x in data if x.get('set',{}).get('name')=='blocked_clients'),{})
        hooks={x['chain'].get('hook'):x['chain'].get('prio') for x in data if 'chain' in x}
        if (definition.get('type')!=['ipv4_addr','ipv4_addr','inet_service'] or
                'timeout' not in definition.get('flags',[]) or chain.get('hook')!='forward' or chain.get('prio')!=-10 or
                clients.get('type')!='ipv4_addr' or 'timeout' not in clients.get('flags',[]) or
                any(hooks.get(h)!=p for h,p in [('prerouting',-110),('input',-10),('output',-10)])):
            raise PolicyError('방화벽 테이블 구조가 예상과 다릅니다.')
        return data

    def ensure(self):
        existing=self.snapshot()
        if existing is not None:
            return existing
        self.remote(f'''nft -f - <<'NFT'
add table inet {TABLE} {{ comment "{SIGNATURE}"; }}
add set inet {TABLE} blocked_connections {{ type ipv4_addr . ipv4_addr . inet_service; flags timeout; timeout 5m; size 64; }}
add set inet {TABLE} blocked_clients {{ type ipv4_addr; flags timeout; timeout 5m; size 64; }}
add chain inet {TABLE} forward {{ type filter hook forward priority -10; policy accept; }}
add chain inet {TABLE} prerouting {{ type filter hook prerouting priority -110; policy accept; }}
add chain inet {TABLE} input {{ type filter hook input priority -10; policy accept; }}
add chain inet {TABLE} output {{ type filter hook output priority -10; policy accept; }}
add rule inet {TABLE} forward ip saddr . ip daddr . tcp dport @blocked_connections counter drop
add rule inet {TABLE} forward ip daddr . ip saddr . tcp sport @blocked_connections counter drop
add rule inet {TABLE} prerouting ip saddr . ip daddr . tcp dport @blocked_connections counter drop
add rule inet {TABLE} input ip saddr @blocked_clients tcp dport 8554 counter drop
add rule inet {TABLE} output ip daddr @blocked_clients tcp sport 8554 counter drop
NFT
''')
        observed=self.snapshot()
        if observed is None:
            raise RuntimeError('방화벽 테이블을 확인할 수 없습니다.')
        self.created=True
        return observed

    def blocks(self,data=None):
        with self.lock:
            if data is None:data=self.snapshot()
            if data is None:return []
            result=[]
            for item in data:
                definition=item.get('set',{})
                if definition.get('name')!='blocked_connections':continue
                for entry in definition.get('elem',[]):
                    element=entry.get('elem',entry) if isinstance(entry,dict) else {}
                    value=element.get('val',element)
                    parts=value.get('concat') if isinstance(value,dict) else None
                    if not parts or len(parts)!=3:
                        raise RuntimeError('예상하지 못한 방화벽 요소 형식입니다.')
                    result.append({'src':str(parts[0]),'dst':str(parts[1]),'dport':int(parts[2]),
                                   'expires_s':element.get('expires'),'timeout_s':element.get('timeout')})
            return result

    def drop_counters(self):
        with self.lock:
            data=self.snapshot()
            if data is None:return 0
            return sum(part['counter'].get('packets',0) for item in data for part in item.get('rule',{}).get('expr',[]) if 'counter' in part)

    @staticmethod
    def client_elements(data):
        values=set()
        for item in data or []:
            definition=item.get('set',{})
            if definition.get('name')!='blocked_clients':continue
            for entry in definition.get('elem',[]):
                element=entry.get('elem',entry) if isinstance(entry,dict) else entry
                value=element.get('val',element) if isinstance(element,dict) else element
                if isinstance(value,str):values.add(value)
        return values

    def apply(self,event,action,ttl=300):
        src,dst,ttl=self.policy.validate(event,ttl)
        with self.lock:
            before=self.ensure()
            connections=self.blocks(before);clients=self.client_elements(before)
            connection_exists=any(b['src']==src and b['dst']==dst and b['dport']==554 for b in connections)
            existing=connection_exists or src in clients
            if action=='block' and existing:
                raise PolicyError('이미 차단된 연결입니다. 해제 후 새 차단 시간을 승인하세요.')
            if action=='block':
                self.remote(f'''nft -f - <<'NFT'
add element inet {TABLE} blocked_connections {{ {src} . {dst} . 554 timeout {ttl}s }}
add element inet {TABLE} blocked_clients {{ {src} timeout {ttl}s }}
NFT
''')
            elif action=='unblock' and existing:
                commands=[]
                if connection_exists:commands.append(f'delete element inet {TABLE} blocked_connections {{ {src} . {dst} . 554 }}')
                if src in clients:commands.append(f'delete element inet {TABLE} blocked_clients {{ {src} }}')
                self.remote("nft -f - <<'NFT'\n"+'\n'.join(commands)+"\nNFT\n")
            elif action not in ('block','unblock'):
                raise PolicyError('지원하지 않는 조치입니다.')
            after=self.snapshot()
            if after is None:raise RuntimeError('방화벽 적용 후 테이블이 사라졌습니다.')
            blocks=self.blocks(after)
            present=any(b['src']==src and b['dst']==dst and b['dport']==554 for b in blocks)
            client_present=src in self.client_elements(after)
            if present!=(action=='block') or client_present!=(action=='block'):
                raise RuntimeError('방화벽 적용 결과가 요청과 다릅니다.')
            return blocks

    def close(self):
        try:
            with self.lock:
                if self.created and self.snapshot() is not None:
                    self.remote(f'nft delete table inet {TABLE}')
                    self.created=False
        finally:self.close_transport()
