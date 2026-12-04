"""Build implementation diagrams as PNG/SVG plus editable Mermaid source."""
from dataclasses import dataclass
import argparse
from pathlib import Path
import html
import json
import shutil
import zipfile

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib import font_manager
from matplotlib.patches import FancyBboxPatch,Polygon,FancyArrowPatch
from matplotlib.path import Path as MPath

HERE=Path(__file__).resolve()
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--repo-root',type=Path,default=HERE.parents[2] if HERE.parent.name=='architecture' else Path.cwd())
parser.add_argument('--export-dir',type=Path)
args=parser.parse_args();REPO=args.repo_root;WINDOWS=args.export_dir
OUT=REPO/'docs/architecture';OUT.mkdir(parents=True,exist_ok=True)
if WINDOWS:WINDOWS.mkdir(parents=True,exist_ok=True)
FONT=next((p for p in [Path('/mnt/c/Windows/Fonts/malgun.ttf'),Path('C:/Windows/Fonts/malgun.ttf')] if p.exists()),None)
if FONT is None:raise RuntimeError('A Korean-capable font is required; configure FONT before rendering.')
font_manager.fontManager.addfont(str(FONT));plt.rcParams.update({'font.family':font_manager.FontProperties(fname=str(FONT)).get_name(),'svg.fonttype':'path','svg.hashsalt':'medsec-architecture-9de5dfe','axes.unicode_minus':False})
INK='#183047';MUTED='#50657b';BORDER='#a7b6c5';DATA='#2864a4';LOG='#087e80';CONTROL='#bb5b20';RED='#a83842'
FILLS={'base':'#f7f9fc','data':'#edf4fc','log':'#edf8f7','control':'#fff4e9','danger':'#fceef0','success':'#edf8f2'}

@dataclass
class Node:
    id:str;label:str;x:float;y:float;w:float=3.2;h:float=1.25;kind:str='base';decision:bool=False;group:str=''
@dataclass
class Edge:
    a:str;b:str;points:list;label:str='';at:tuple=None;kind:str='data';both:bool=False

class Diagram:
    def __init__(self,name,title,subtitle,w=18,h=11):
        self.name=name;self.title=title;self.subtitle=subtitle;self.w=w;self.h=h;self.nodes={};self.edges=[];self.groups=[];self.notes=[]
    def node(self,id,label,x,y,**kw):self.nodes[id]=Node(id,label,x,y,**kw);return id
    def group(self,id,label,x,y,w,h):self.groups.append((id,label,x,y,w,h))
    def edge(self,a,b,points,label='',at=None,kind='data',both=False):self.edges.append(Edge(a,b,points,label,at,kind,both))
    def note(self,x,y,text):self.notes.append((x,y,text))
    def render(self):
        fig=plt.figure(figsize=(self.w,self.h),dpi=140,facecolor='white');ax=fig.add_axes([0,0,1,1]);ax.set_xlim(0,self.w);ax.set_ylim(self.h,0);ax.axis('off')
        ax.text(.55,.55,self.title,fontsize=22,fontweight='bold',color=INK,va='center')
        ax.text(.55,1.02,self.subtitle,fontsize=11,color=MUTED,va='center')
        for _,label,x,y,w,h in self.groups:
            ax.add_patch(FancyBboxPatch((x,y),w,h,boxstyle='round,pad=0.015,rounding_size=.12',facecolor='#fafbfd',edgecolor='#c9d3de',linewidth=1,zorder=0))
            ax.text(x+.16,y+.24,label,fontsize=12,color=MUTED,fontweight='bold',va='center')
        for e in self.edges:
            color={'data':DATA,'log':LOG,'control':CONTROL,'danger':RED,'base':MUTED}[e.kind]
            path=MPath(e.points,[MPath.MOVETO]+[MPath.LINETO]*(len(e.points)-1))
            arrow=FancyArrowPatch(path=path,arrowstyle='<->' if e.both else '-|>',mutation_scale=15,linewidth=1.6,color=color,
                                  linestyle='--' if e.kind in ('log','control','base') else '-',zorder=1)
            ax.add_patch(arrow)
            if e.label:
                x,y=e.at or e.points[len(e.points)//2]
                ax.text(x,y,e.label,fontsize=10.5,color=color,ha='center',va='center',linespacing=1.45,
                        bbox={'facecolor':'white','edgecolor':'none','pad':2},zorder=5)
        for n in self.nodes.values():
            if n.decision:
                ax.add_patch(Polygon([(n.x-n.w/2,n.y),(n.x,n.y-n.h/2),(n.x+n.w/2,n.y),(n.x,n.y+n.h/2)],facecolor=FILLS[n.kind],edgecolor=BORDER,linewidth=1.3,zorder=3))
            else:
                ax.add_patch(FancyBboxPatch((n.x-n.w/2,n.y-n.h/2),n.w,n.h,boxstyle='round,pad=0.02,rounding_size=.13',
                                          facecolor=FILLS[n.kind],edgecolor=BORDER,linewidth=1.2,zorder=3))
            ax.text(n.x,n.y,n.label,fontsize=12 if not n.decision else 11.5,ha='center',va='center',color=INK,linespacing=1.6,zorder=4)
        for x,y,text in self.notes:ax.text(x,y,text,fontsize=10.5,color=MUTED,va='top',linespacing=1.5)
        ax.text(.55,self.h-.3,'구현 기준 9de5dfe · physical-camera-nids · 2026-12-04',fontsize=9.5,color=MUTED)
        for ext in ['png','svg']:
            target=OUT/f'{self.name}.{ext}'
            fig.savefig(target,dpi=140,facecolor='white',metadata={'Description':self.title,'Date':'2026-12-04'} if ext=='svg' else None)
            if ext=='svg':target.write_text('\n'.join(line.rstrip() for line in target.read_text().splitlines())+'\n')
        plt.close(fig)
        lines=['flowchart TB']
        def declaration(n):
            text=html.escape(n.label).replace('\n','<br/>');return f'  {n.id}{{"{text}"}}' if n.decision else f'  {n.id}["{text}"]'
        for gid,label,*_ in self.groups:
            lines.append(f'  subgraph {gid}["{label}"]')
            lines.extend('  '+declaration(n) for n in self.nodes.values() if n.group==gid);lines.append('  end')
        lines.extend(declaration(n) for n in self.nodes.values() if not n.group)
        for e in self.edges:
            connector='<-->' if e.both else '-.->' if e.kind in ('log','control','base') else '-->'
            label=html.escape(e.label).replace('\n','<br/>').replace('|','&#124;')
            lines.append(f'  {e.a} {connector}'+(f'|"{label}"|' if label else '')+f' {e.b}')
        for kind,color in FILLS.items():
            lines.append(f'  classDef {kind} fill:{color},stroke:{BORDER},color:{INK}')
            names=','.join(n.id for n in self.nodes.values() if n.kind==kind)
            if names:lines.append(f'  class {names} {kind}')
        (OUT/f'{self.name}.mmd').write_text('\n'.join(lines)+'\n')


def overview():
    d=Diagram('01-system-overview','01  전체 구성도','인증된 정상 영상 유지 · 시험 요청 관측 · ML 경보 후 운영자 승인 차단',18,10.8)
    d.group('clients','전용 클라이언트 VM',.5,1.8,3.6,4.5)
    d.node('normal','정상 사용자 VM\n10.0.40.10\n저장된 정상 계정으로 인증',2.3,3.1,w=3.1,h=1.5,kind='success',group='clients')
    d.node('trial','시험 사용자 VM\n203.0.113.50\n직접 입력한 ID/PW만 사용',2.3,5.25,w=3.1,h=1.5,kind='data',group='clients')
    d.node('router','OpenWrt VM\nIP 차단 검사 + RTSP 인증 중계\n카메라 TCP 554 → gateway 8554',7,4.1,w=4.5,h=2.3,kind='data')
    d.node('camera','실제 물리 카메라\n192.168.219.184:554\nID/PW의 Digest 인증 판정',12.1,4.1,w=4.3,h=1.8,kind='data')
    d.node('ui','한 화면 대시보드\n정상 영상 / 시험 영상\n로그·경보 / 접근 시험 터미널',15.6,7.1,w=3.6,h=2.1)
    d.node('logs','OpenWrt 원본 인증 로그\nevents.jsonl\nchallenge / 성공 / 실제 실패',7,7.1,w=4,h=1.5,kind='log')
    d.node('ml','인증 로그 ML\nOneClassSVM\n실패 3회/60초 + 이상 판정',11.4,7.1,w=3.8,h=1.5,kind='log')
    d.node('decode','WSL 영상 수신기\nVM 경유 실제 RTSP 디코딩',2.3,7.8,w=3.6,h=1.3,kind='data')
    d.edge('normal','router',[(3.85,3.1),(4.35,3.1),(4.35,3.65),(4.75,3.65)],'인증·영상',at=(4.35,2.55),both=True)
    d.edge('trial','router',[(3.85,5.25),(4.35,5.25),(4.35,4.6),(4.75,4.6)],both=True)
    d.edge('router','camera',[(9.25,4.1),(9.95,4.1)],both=True)
    d.edge('router','logs',[(7,5.25),(7,6.35)],'① 실제 응답 관측',at=(8.4,5.8),kind='log')
    d.edge('logs','ml',[(9,7.1),(9.5,7.1)],kind='log')
    d.edge('ml','ui',[(13.3,7.1),(13.8,7.1)],kind='log')
    d.edge('ui','router',[(15.6,6.05),(15.6,1.75),(7,1.75),(7,2.95)],'② 경보 검토 → 운영자 승인 → IP 차단',at=(10.7,1.75),kind='control')
    d.edge('normal','decode',[(.75,3.1),(.25,3.1),(.25,7.8),(.5,7.8)])
    d.edge('trial','decode',[(2.3,6),(2.3,7.15)])
    d.edge('decode','ui',[(4.1,7.8),(4.4,7.8),(4.4,9.1),(15.6,9.1),(15.6,8.15)],'③ 인증·열람 권한 확인 후 영상 표시',at=(9.8,9.1))
    d.note(.6,9.65,'시험 화면 초기값: 검은 화면  ·  사전·사후 IP 차단 가능  ·  정상 IP는 차단 대상에서 제외')
    return d

def architecture():
    d=Diagram('02-component-architecture','02  소프트웨어 아키텍처','브라우저 · WSL 관제 서버 · OpenWrt 네이티브 분석의 실행 위치와 역할',18,11.8)
    d.node('browser','브라우저 — http://127.0.0.1:8765\n좌: 정상·시험 영상 / 로그·ML 경보     우: ID/PW 입력·실제 요청 결과\n운영자 열람 세션과 카메라 ID/PW 인증을 별도로 확인',9,2.05,w=15.6,h=1.55)
    d.group('host','Windows / WSL 호스트',.6,3.25,16.8,3.2)
    d.node('server','server.py\nHTTP · 세션 · CSRF\n승인 조치 / recovery.py',2.7,4.65,w=3.5,h=1.6,group='host')
    d.node('session','auth_session.py\nSSH 로그 수집·60초 집계\n시험 인증 · 경보 생성',6.9,4.65,w=3.5,h=1.6,kind='log',group='host')
    d.node('model','auth_model.py\nStandardScaler + OneClassSVM\n정상 인증 기반 이상 탐지',11.1,4.65,w=3.5,h=1.6,kind='log',group='host')
    d.node('video','video.py\nPyAV 실제 영상 디코딩\n18554 / 18555 경유',15.3,4.65,w=3.5,h=1.6,kind='data',group='host')
    d.group('routervm','전용 OpenWrt VM',.6,7.6,16.8,2.9)
    d.node('fw','nftables\n승인 IP / TTL 차단\n사전 NAT·gateway 양방향',2.7,8.95,w=3.5,h=1.6,kind='control',group='routervm')
    d.node('gateway','auth_gateway.c\nRTSP Digest 중계·관측\n원본 JSONL 로그 생성',6.9,8.95,w=3.5,h=1.6,kind='log',group='routervm')
    d.node('extractor','flow_extractor_openwrt\neth0/eth1 NAT client edges\n양방향 Flow 7개 피처',11.1,8.95,w=3.5,h=1.6,kind='data',group='routervm')
    d.node('detector','nids_detector_openwrt\n팀 main K=100 C 모델\nFlow 판정·경고 필터',15.3,8.95,w=3.5,h=1.6,kind='data',group='routervm')
    d.edge('browser','server',[(2.7,2.825),(2.7,3.85)],'HTTP API',at=(2.7,3.23),kind='base',both=True)
    d.edge('video','browser',[(15.3,3.85),(15.3,2.825)],'server.py 경유 JPEG',at=(15.3,3.23))
    d.edge('session','server',[(5.15,4.65),(4.45,4.65)],kind='log')
    d.edge('session','model',[(8.65,4.65),(9.35,4.65)],kind='log',both=True)
    d.edge('server','fw',[(2.7,5.45),(2.7,8.15)],'SSH 승인 명령',at=(2.7,7.1),kind='control')
    d.edge('gateway','session',[(6.9,8.15),(6.9,5.45)],'SSH JSONL 수집',at=(6.9,7.1),kind='log')
    d.edge('extractor','detector',[(12.85,8.95),(13.55,8.95)])
    d.edge('detector','server',[(15.3,8.15),(15.3,6.9),(4.5,6.9),(4.5,5.9),(2.7,5.9),(2.7,5.45)],'SSH Flow 판정·경고',at=(11.1,6.9),kind='base')
    d.note(.65,10.8,'인증 ML은 WSL에서 실행한다. 팀 Flow C 모델은 OpenWrt에서 실행하며 인증 실패를 직접 판정하지 않는다.')
    return d

def topology():
    d=Diagram('03-network-topology','03  네트워크 토폴로지','영상 경로와 관리 경로를 분리한 실습 전용 QEMU 환경',19.5,11)
    d.node('browser','Windows 브라우저\n운영자 / 시험 화면',2,2.1,w=3.1,h=1.2)
    d.node('backend','WSL 관제 서버\n127.0.0.1:8765',2,4.2,w=3.1,h=1.2)
    d.node('receiver','WSL 디코더·인증 시험\nlocalhost:18554 / 18555',2,7.3,w=3.4,h=1.3,kind='data')
    d.node('admin','정상 VM\neth0: 10.0.40.10\neth1: 10.0.70.15:8554',6.2,4.35,w=3.6,h=1.5,kind='success')
    d.node('trial','시험 VM\neth0: 203.0.113.50\neth1: 10.0.80.15:8554',6.2,7.45,w=3.6,h=1.5,kind='data')
    d.node('router','OpenWrt VM\neth0: 10.0.40.1\neth1: 203.0.113.1\n\n원래 카메라 TCP 554 요청\n→ 인증 gateway :8554\n\nnftables IP 차단\neth6: 10.0.60.15/24',11,5.9,w=4,h=4.6,kind='data')
    d.node('nat','QEMU user NAT\n10.0.60.2\n호스트 네트워크 경유',14.8,5.9,w=2.8,h=1.7)
    d.node('camera','물리 카메라\n192.168.219.184\nRTSP TCP 554',18,5.9,w=2.6,h=1.7,kind='data')
    d.edge('browser','backend',[(2,2.7),(2,3.6)],'HTTP',at=(2,3.15),kind='base',both=True)
    d.edge('backend','router',[(3.55,4.2),(3.9,4.2),(3.9,2.65),(11,2.65),(11,3.6)],'관리: localhost:2223 → eth5 SSH :22 (DHCP)',at=(8.7,2.65),kind='base',both=True)
    d.edge('receiver','admin',[(3.7,7.3),(4.05,7.3),(4.05,4.35),(4.4,4.35)],'18554 → 8554',at=(3.95,5.65),both=True)
    d.edge('receiver','trial',[(3.7,7.3),(4.05,7.3),(4.05,7.45),(4.4,7.45)],'18555 → 8554',at=(4.1,8.35),both=True)
    d.edge('admin','router',[(8,4.35),(9,4.35)],'admin 링크',at=(8.5,3.75),both=True)
    d.edge('trial','router',[(8,7.45),(9,7.45)],'가상 WAN',at=(8.5,8.15),both=True)
    d.edge('router','nat',[(13,5.9),(13.4,5.9)],both=True)
    d.edge('nat','camera',[(16.2,5.9),(16.7,5.9)],both=True)
    d.note(.65,9.1,'영상 요청 출발 IP는 VM eth0 주소다. eth1은 호스트→VM 영상 중계 접근용이며, 원래 카메라 목적지는 554로 유지한다.')
    d.note(.65,9.65,'전용 가상 링크: 230.0.0.2:10001(admin) / :10002(wan)  ·  eth2/3/4 기존 구역 보존  ·  실제 공인 인터넷 공격 경로 아님')
    return d

def auth_flow():
    d=Diagram('04-auth-alert-block-flow','04  인증 → ML 경보 → 승인 차단 흐름','최초 시험 화면은 검은 화면 · 실제 카메라 응답으로 인증 결과를 기록',18,15.8)
    d.node('input','시험 사용자가 ID/PW 입력\n시험 VM에서 실제 RTSP 접속',3.2,2.05,w=4,h=1.25)
    d.node('blocked','시험 IP가\n차단 중인가?',3.2,4,w=3.8,h=1.5,decision=True,kind='control')
    d.node('drop','OpenWrt 커널 DROP\n연결 거부·DROP 카운터 확인\n시험 영상 접근 불가',9,4,w=4.3,h=1.6,kind='danger')
    d.node('challenge','최초 DESCRIBE → 401 challenge\n실패 횟수에 포함하지 않음',3.2,6.05,w=4.1,h=1.35,kind='log')
    d.node('auth','Digest 응답 후\n카메라가 인증 성공?',3.2,8.2,w=4,h=1.7,decision=True)
    d.node('success','OpenWrt 인증 성공 기록\n시험 열람 쿠키·수신기 허용',9,8.2,w=4.3,h=1.45,kind='success')
    d.node('video','시험 영상 실제 수신\n정상 영상도 계속 수신',14.5,8.2,w=4,h=1.45,kind='success')
    d.node('failure','Authorization 후 401/403\n실제 인증 실패 로그 누적',3.2,10.4,w=4.1,h=1.35,kind='log')
    d.node('gate','60초 실패 ≥ 3회\nAND OneClassSVM 이상?',9,10.4,w=4.1,h=1.8,decision=True,kind='log')
    d.node('alert','대시보드 인증 ML ALERT\nIP·실패 횟수·점수 제시',14.5,10.4,w=4,h=1.35,kind='danger')
    d.node('review','운영자가\n차단 승인?',14.5,12.6,w=3.7,h=1.6,decision=True,kind='control')
    d.node('block','nftables IP / TTL 차단\n새 접속 + 기존 영상 차단',9,12.6,w=4.1,h=1.35,kind='control')
    d.node('stopped','시험 영상 수신 중단\n정상 IP 영상은 유지',3.2,12.6,w=4.1,h=1.35,kind='danger')
    d.node('observe','로그 수집·관찰 계속',9,14.4,w=4.1,h=.9)
    d.node('pending','경보 검토 대기\n자동 차단하지 않음',14.5,14.4,w=4.1,h=.9)
    d.edge('input','blocked',[(3.2,2.675),(3.2,3.25)])
    d.edge('blocked','drop',[(5.1,4),(6.85,4)],'예',at=(6,3.7),kind='danger')
    d.edge('blocked','challenge',[(3.2,4.75),(3.2,5.375)],'아니오',at=(3.85,5.06))
    d.edge('challenge','auth',[(3.2,6.725),(3.2,7.35)],'Digest 응답',at=(4.2,7.04))
    d.edge('auth','success',[(5.2,8.2),(6.85,8.2)],'인증된 200',at=(6,7.8))
    d.edge('success','video',[(11.15,8.2),(12.5,8.2)])
    d.edge('auth','failure',[(3.2,9.05),(3.2,9.725)],'실패',at=(3.8,9.4),kind='danger')
    d.edge('failure','gate',[(5.25,10.4),(6.95,10.4)],kind='log')
    d.edge('gate','alert',[(11.05,10.4),(12.5,10.4)],'예',at=(11.8,10.07),kind='log')
    d.edge('gate','observe',[(9,11.3),(11.55,11.3),(11.55,14.4),(11.05,14.4)],'아니오',at=(11.55,13.7),kind='base')
    d.edge('alert','review',[(14.5,11.075),(14.5,11.8)],kind='control')
    d.edge('review','block',[(12.65,12.6),(11.05,12.6)],'승인',at=(11.85,12.24),kind='control')
    d.edge('block','stopped',[(6.95,12.6),(5.25,12.6)],kind='danger')
    d.edge('review','pending',[(14.5,13.4),(14.5,13.95)],'보류',at=(15.1,13.7),kind='base')
    d.note(.65,15.05,'기존에 인증된 시험 세션은 새 인증 실패만으로 끊지 않는다. 운영자 IP 차단 시 기존 영상도 중단하며, 해제 후 다시 인증한다.')
    return d

def recovery_flow():
    d=Diagram('05-recovery-flow','05  상태 새로고침·운영자·정상 영상 복구','화면 새로고침 / 정상 수신기 재연결 / 서버 재시작의 범위를 구분',18,12.3)
    d.node('refresh','표시 지연·오류 발견 → 상태 새로고침\n오래된 조회 취소 · 세션/상태/영상 재조회 · 응답 제한 8초',9,2.1,w=15.6,h=1.4)
    d.node('offline','관제 서버 응답 없음',2.6,4.2,w=3.8,h=1.25,kind='danger')
    d.node('expired','운영자 세션 해제\n보기 전용',9,4.2,w=3.8,h=1.25,kind='control')
    d.node('normal','운영자 세션은 정상\n정상 영상만 중단',15.4,4.2,w=3.8,h=1.25,kind='data')
    d.node('start','관제 서버 시작.cmd\n실습 VM·카메라 연결 확인',2.6,6.4,w=4.1,h=1.45)
    d.node('code','로컬 복구 코드 복사 도우미\n운영자 세션 복구 창에 붙여넣기\n코드 검증·분당 5회 제한',9,6.4,w=4.5,h=1.65,kind='control')
    d.node('retry','정상 영상 다시 연결\n저장된 ID/PW 실제 인증 확인',15.4,6.4,w=4.1,h=1.45,kind='data')
    d.node('boot','서버 재시작은 시연 기록·세션 새 시작\nOpenWrt /tmp 로그는 공유기 재부팅 전 보존',2.6,9.1,w=4.5,h=1.8)
    d.node('session','성공 시 운영자 세션 재발급\n코드·쿠키·CSRF·일회용 링크 교체\n카메라 시험 인증은 유지',9,9.1,w=4.5,h=1.8,kind='success')
    d.node('restore','성공 → 정상 수신기만 교체\n계정 오류 → ID/PW 수정 후 검증\n검증 성공 때만 0600으로 저장',15.4,9.1,w=4.5,h=1.8,kind='success')
    for id,x in [('offline',2.6),('expired',9),('normal',15.4)]:d.edge('refresh',id,[(x,2.8),(x,3.575)],kind='base')
    for a,b,x in [('offline','start',2.6),('expired','code',9),('normal','retry',15.4)]:d.edge(a,b,[(x,4.825),(x,5.575 if b=='code' else 5.675)],kind='base')
    d.edge('start','boot',[(2.6,7.125),(2.6,8.2)],kind='base')
    d.edge('code','session',[(9,7.225),(9,8.2)],'정확한 복구 코드',at=(10.3,7.7),kind='control')
    d.edge('retry','restore',[(15.4,7.125),(15.4,8.2)])
    d.note(.65,10.7,'화면 새로고침·정상 영상 재연결: 인증 실패 기록 / 경보 / 시험 사용자 IP 차단 / 고정 ML 기준 유지')
    d.note(.65,11.2,'잘못된 정상 계정 입력: 기존 계정·수신기 보존  ·  네트워크 오류 지속: 카메라 전원·네트워크·전용 실습 VM 점검')
    return d


diagrams=[overview(),architecture(),topology(),auth_flow(),recovery_flow()]
for diagram in diagrams:diagram.render()
manifest={'code_baseline':'9de5dfe','branch':'physical-camera-nids','date_kst':'2026-12-04',
          'diagrams':[{'name':d.name,'title':d.title,'files':[d.name+'.'+ext for ext in ['png','svg','mmd']]} for d in diagrams]}
(OUT/'manifest.json').write_text(json.dumps(manifest,ensure_ascii=False,indent=2)+'\n')
readme='''# 물리 카메라 NIDS — 구현 구성도

구현 기준: `9de5dfe`, `physical-camera-nids`, 2026-12-04. 설계 예정 기능과 운영 중인 기능을 섞지 않고 현재 코드의 경로를 표현했다.

| 그림 | 용도 |
|---|---|
| 01 전체 구성도 | 정상/시험 사용자, 실제 카메라, 로그·인증 ML·승인 차단의 관계 |
| 02 소프트웨어 아키텍처 | 브라우저, WSL 서비스, OpenWrt 프로세스의 실행 위치 |
| 03 네트워크 토폴로지 | 실제 IP·NIC·포트 포워딩·QEMU NAT와 관리 경로 |
| 04 인증·경보·차단 흐름 | 최초 challenge 제외, 인증 성공, 실패 누적·ML, 운영자 승인, 사전/사후 차단 |
| 05 복구 흐름 | 상태 새로고침, 정상 영상 재연결, 운영자 세션 복구, 서버 재시작 범위 |

각 그림은 PNG(바로 사용), SVG(확대·인쇄), Mermaid `.mmd`(구조 수정)를 제공한다. `build_diagrams.py`가 고정 배치 PNG/SVG와 같은 연결 관계의 Mermaid를 생성한다. 재생성에는 matplotlib와 맑은 고딕이 필요하다. Mermaid의 자동 배치는 PNG와 다를 수 있다.

실선 파랑은 인증·영상 또는 데이터 경로, 청록 점선은 인증 로그/ML, 주황 점선은 운영자 승인 조치, 회색 점선은 관리·상태 경로다. 두 방향 화살표는 요청/응답 또는 영상 반환을 함께 나타낸다.

## 구현과 대조할 때의 핵심

- 카메라 ID/PW 인증과 대시보드 운영자 세션은 별도다. 정상 영상은 저장된 정상 계정으로 인증한다. 시험 영상은 입력한 계정만 사용하며 최초에는 검은 화면이다.
- 브라우저의 시험 입력은 임의 셸이 아니다. 고정된 실제 RTSP 인증 요청을 시험 VM 경로로 실행하고 결과를 표시한다.
- 원래 목적지 `192.168.219.184:554`를 유지한 채 OpenWrt가 인증 gateway `:8554`로 리다이렉트한다. 커널 차단은 NAT 전과 gateway 양방향에 적용한다.
- 실제 카메라가 Digest 응답을 판정한다. 최초 401 challenge와 Authorization 후 401/403 인증 실패를 구분한다. 네트워크 연결 오류를 비밀번호 실패로 세지 않는다.
- 인증 ML은 WSL의 StandardScaler + OneClassSVM이다. 정상 인증 12개 + 조용한 상태 1개를 기준으로 사용한다. 60초 실패 3회 이상 AND 모델 이상 판정을 함께 요구한다. 독립 공격 정확도 검증을 뜻하지 않는다.
- 팀 main K=100 Flow C 모델과 추출기는 OpenWrt에서 실행한다. 인증 로그 ML과 입력·목적을 구분한다.
- 운영자가 IP/TTL 차단을 승인한다. 정상 IP는 보호한다. 새 접속과 이미 인증된 시험 영상 모두 차단할 수 있다. 이미 인증된 세션은 추가 인증 실패만으로 끊지 않고 IP 차단 시 끊는다.
- VM `eth1`의 10.0.70/80 관리 NIC는 호스트→VM 중계 접근용이다. 카메라 요청 출발 IP는 각 VM `eth0`의 10.0.40.10 / 203.0.113.50이다. 이 WAN은 격리된 가상 실습망이다.
- OpenWrt 로그는 `/tmp/medsec-auth/events.jsonl`(약 2MiB 순환, 재부팅 시 소멸)에 생성한다. 비밀번호·Digest Authorization 원문은 기록하지 않는다. SSH로 수집·추출한다.
- 화면 새로고침과 정상 영상 복구는 실패 로그·경보·IP 차단·고정 모델을 유지한다. 서버 재시작은 메모리 시연 상태·세션을 새로 시작한다.

## 코드 근거

| 책임 | 코드 |
|---|---|
| VM/NIC·호스트 포트 | [up.sh](../../deploy/physical-camera/up.sh), [tcp_relay.c](../../deploy/physical-camera/tcp_relay.c) |
| 라우팅·방화벽 기본 | [render_config.py](../../deploy/physical-camera/render_config.py), [network](../../deploy/openwrt/config/network) |
| 인증 관측·중계 | [auth_gateway.c](../../deploy/auth/auth_gateway.c), [setup_rules.sh](../../deploy/auth/setup_rules.sh) |
| 로그 집계·시험 인증 | [auth_session.py](../../deploy/dashboard/auth_session.py), [rtsp_auth.py](../../deploy/auth/rtsp_auth.py) |
| 인증 ML | [auth_model.py](../../deploy/auth/auth_model.py) |
| Flow C 모델 실행 | [command.py](../../deploy/dashboard/command.py), [run_console.sh](../../deploy/integration/run_console.sh) |
| 승인 차단 | [firewall.py](../../deploy/dashboard/firewall.py) |
| 영상·운영자 세션 | [server.py](../../deploy/dashboard/server.py), [video.py](../../deploy/dashboard/video.py) |
| 복구 | [recovery.py](../../deploy/dashboard/recovery.py), [복구 안내](../../deploy/auth/RECOVERY_GUIDE.md) |

'''
for d in diagrams:
    readme+=f'## {d.title}\n\n![{d.title}]({d.name}.png)\n\n[확대용 SVG]({d.name}.svg) · [Mermaid 원본]({d.name}.mmd)\n\n'
(OUT/'README.md').write_text(readme.rstrip()+'\n')
if HERE.resolve()!=(OUT/'build_diagrams.py').resolve():shutil.copyfile(HERE,OUT/'build_diagrams.py')
if WINDOWS:
    for p in OUT.iterdir():
        if p.is_file():shutil.copyfile(p,WINDOWS/p.name)
    archive=WINDOWS.parent/'MedSec_Architecture_Diagrams.zip'
    with zipfile.ZipFile(archive,'w',zipfile.ZIP_DEFLATED) as z:
        for p in sorted(WINDOWS.iterdir()):
            if p.is_file():z.write(p,arcname='MedSec_Architecture/'+p.name)
print(json.dumps({'diagrams':len(diagrams),'png_svg_mermaid_files':15,'output':str(WINDOWS or OUT)},ensure_ascii=False))
