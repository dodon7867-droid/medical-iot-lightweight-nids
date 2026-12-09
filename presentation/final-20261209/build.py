"""Build a substantive English deck and WBS17 charts from frozen evidence only."""
from pathlib import Path
import argparse, csv, hashlib, html, json, sys
W=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(W/'MedSec_Final/.presentation-tools'))
from reportlab.pdfgen import canvas
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.lib.colors import HexColor
from reportlab.platypus import Paragraph
from reportlab.lib.styles import ParagraphStyle
from reportlab.graphics import renderSVG
from reportlab.graphics.shapes import Drawing, Rect, String
import pymupdf

local=(W/'MedSec_Final/nids-dashboard-integration').exists()
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--output',type=Path,default=W/'MedSec_Final/final-presentation-20261209' if local else Path(__file__).resolve().parent)
parser.add_argument('--evidence-dir',type=Path,default=W/'MedSec_Final/nids-dashboard-integration' if local else Path(__file__).resolve().parent.parent/'integrated-dashboard/evidence')
args=parser.parse_args();O=args.output;O.mkdir(parents=True,exist_ok=True);E=args.evidence_dir
F=E/'final_evaluation'
rows=list(csv.DictReader((F/'three_configs_B.csv').open(encoding='utf-8-sig')))
assert [(r['false_alerts'],r['sessions_caught']) for r in rows]==[('20','2/4'),('4','0/4'),('4','2/4')]
assert json.loads((E/'physical_ml_acceptance.json').read_text())['passed']
for name,file in [('Sans','arial.ttf'),('Bold','arialbd.ttf'),('Serif','georgia.ttf')]:
    linux={'Sans':'/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf','Bold':'/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf','Serif':'/usr/share/fonts/truetype/dejavu/DejaVuSerif.ttf'}
    font=Path('C:/Windows/Fonts')/file
    if not font.exists():font=Path(linux[name])
    pdfmetrics.registerFont(TTFont(name,str(font)))
BG='#F5F3EC';INK='#1F322D';TEAL='#21715D';MUTE='#61716A';LINE='#D4DCD5';PALE='#E5EDE7';RED='#A64B38';GOLD='#B28237'
PW,PH=1280,720
BASE='https://github.com/dodon7867-droid/medical-iot-lightweight-nids'
REV='822c259c7419e91f95c237cc6da7e1d38327c420'
CODE=BASE+'/tree/physical-camera-nids'
FINAL=BASE+'/blob/'+REV+'/results/final/three_configs_B.csv'
RESP=BASE+'/blob/'+REV+'/src/s11_response.py'
KIT='https://docs.google.com/document/d/1-L1KuCDLjEE1mY95ItYHNPknJFphHNhBZjDaUBkpSIQ/edit'
DATA='https://www.kaggle.com/datasets/abdullah001234/medsec-25-iomt-cybersecurity-dataset'
ACCEPT=BASE+'/blob/eb9bc84f1f92932704c84c09919c85fb6b272a2c/experiments/rtsp_auth_v5/results/full_path_acceptance_20261208.json'
AUTH=BASE+'/tree/physical-camera-nids/experiments/rtsp_auth_v5'
times=[15,25,35,40,35,90,25,10]
titles=['Protect access. Preserve monitoring.','Traffic alone does not explain authentication.','One access path. Traceable evidence. Selective response.','Run B: fewer false alerts, incomplete coverage.','A working chain is different from an accurate detector.','Demonstrate the service, then show its evidence.','The contribution is safer operation under uncertainty.','Code, data and viewing instructions.','Appendix: model roles and qualifications','Appendix: response metrics need causal interpretation','Appendix: readiness and ownership']
notes=[
 ['Monitoring continuity','Access control','Healthcare-inspired prototype'],
 ['Dataset shortcuts','Three traffic heads','Separate authentication model'],
 ['VM enforcement','Host boundaries','Human approval'],
 ['20 to 4','Two of four','Recon missed'],
 ['Offline / team / physical','Six live checks','Limits of evidence'],
 ['One selected 90-second demo','Label live versus replay','Normal user protected'],
 ['Evidence before action','Minimal privileges','Validate at school'],
 ['English PDF','Code and dataset links','25-second buffer']]

def text(c,s,x,y,w=1120,size=21,font='Sans',color=INK):
    p=Paragraph(html.escape(s).replace('\n','<br/>'),ParagraphStyle('p',fontName=font,fontSize=size,leading=size*1.28,textColor=HexColor(color)))
    _,h=p.wrap(w,1000)
    assert y+h<704,(s,y,h)
    p.drawOn(c,x,PH-y-h)
    return h
def box(c,x,y,w,h,fill=PALE):
    c.setFillColor(HexColor(fill));c.setStrokeColor(HexColor(LINE));c.roundRect(x,PH-y-h,w,h,12,stroke=1,fill=1)
def line(c,x1,y1,x2,y2,color=TEAL,width=2):
    c.setStrokeColor(HexColor(color));c.setLineWidth(width);c.line(x1,PH-y1,x2,PH-y2)
def arrow(c,x1,y1,x2,y2):
    import math
    line(c,x1,y1,x2,y2)
    a=math.atan2(y2-y1,x2-x1);s=9
    line(c,x2,y2,x2-s*math.cos(a-.5),y2-s*math.sin(a-.5));line(c,x2,y2,x2-s*math.cos(a+.5),y2-s*math.sin(a+.5))
def link(c,label,url,x,y,w=1120,size=12):
    h=text(c,label,x,y,w,size,color=TEAL);c.linkURL(url,(x,PH-y-h,x+w,PH-y),relative=0,thickness=0);return h
def header(c,i):
    c.setFillColor(HexColor(BG));c.rect(0,0,PW,PH,fill=1,stroke=0)
    text(c,'MEDSEC / EVIDENCE-BASED CAMERA ACCESS',58,25,900,12,'Bold',TEAL)
    text(c,'ENGLISH DRAFT · 09 DEC 2026',935,25,300,11,color=MUTE)
    if i: text(c,titles[i],58,70,1160,36,'Serif')
    line(c,58,660,1222,660,LINE,1)
    text(c,'AI AND SECURITY TECHNOLOGY · Main: 4:35 + 0:25 buffer · Appendices: Q&A only',58,679,1110,11,color=MUTE)
    text(c,f'{i+1:02d} / 11',1142,679,90,11,color=MUTE)
def bullets(c,items,x,y,w,size=21,gap=14):
    for item in items:y+=text(c,item,x,y,w,size)+gap
    return y
def node(c,title,body,x,y,w=250,h=115):
    box(c,x,y,w,h);text(c,title,x+16,y+15,w-32,21,'Bold');text(c,body,x+16,y+51,w-32,15,color=MUTE)

chart=Drawing(1136,290)
for x,title in [(0,'False alerts (count)'),(596,'Attack sessions detected / 4')]:
    chart.add(String(x,270,title,fontName='Bold',fontSize=22,fillColor=HexColor(INK)))
names=['Trees','+ warning filters','+ device profile']
for i,r in enumerate(rows):
    yy=214-i*74
    for x,maximum,value in [(0,20,int(r['false_alerts'])),(596,4,int(r['sessions_caught'].split('/')[0]))]:
        chart.add(String(x,yy,names[i],fontName='Sans',fontSize=16,fillColor=HexColor(INK)))
        chart.add(Rect(x+180,yy-4,275,22,fillColor=HexColor(PALE),strokeColor=None))
        chart.add(Rect(x+180,yy-4,275*value/maximum,22,fillColor=HexColor(TEAL if i==2 else '#95A99F'),strokeColor=None))
        chart.add(String(x+468,yy,str(value),fontName='Bold',fontSize=20,fillColor=HexColor(INK)))
renderSVG.drawToFile(chart,str(O/'WBS17_RunB_final.svg'))
svg=O/'WBS17_RunB_final.svg'
svg.write_text(svg.read_text(encoding='utf-8').replace('font-family: Bold;','font-family: Arial; font-weight: bold;').replace('font-family: Sans;','font-family: Arial;'),encoding='utf-8')
cc=canvas.Canvas(str(O/'WBS17_RunB_final.pdf'),pagesize=(1280,430));cc.setFillColor(HexColor(BG));cc.rect(0,0,1280,430,fill=1,stroke=0)
from reportlab.graphics import renderPDF
renderPDF.draw(chart,cc,72,89)
cc.setFillColor(HexColor(MUTE));cc.setFont('Sans',14);cc.drawString(72,55,'Frozen Run B: 2.21 benign hours; 4 attack sessions. Counts, not a 24-hour field measurement.')
cc.showPage();cc.save()

c=canvas.Canvas(str(O/'presentation.pdf'),pagesize=(PW,PH))
c.setTitle('Protect Access. Preserve Monitoring. — Evidence Update 09 Dec 2026');c.setAuthor('MedSec project team — draft for team review')
for i in range(11):
    header(c,i)
    if i==0:
        text(c,'Protect access.\nPreserve monitoring.',58,125,1100,64,'Serif')
        text(c,'A lightweight, evidence-informed security service\nfor camera access and IoT network operation.',62,330,1090,28,color=MUTE)
        box(c,60,465,1158,118)
        text(c,'The service question',82,482,500,17,'Bold',TEAL)
        text(c,'Can we stop suspicious access while a legitimate viewer stays connected?',82,514,1090,25)
        text(c,'Healthcare-inspired home lab; consumer camera; no measured clinical outcome or adoption survey.',62,613,1140,15,color=MUTE)
    elif i==1:
        text(c,'The useful result is the decision boundary between evidence sources.',60,135,1150,25,color=TEAL)
        node(c,'3 frozen traffic trees','7 flow features\nFlood / password guess / stage',60,205,530,136)
        node(c,'1 authentication model','9 episode features\nCompleted RTSP authentication outcomes',650,205,570,136)
        bullets(c,['Burst counts and minimum inter-arrival time can reflect the testbed as well as an attack.','Encrypted or payload-free traffic features do not reveal whether a camera password was correct.','Use authentication evidence for access abuse; keep model predictions, rules and profile violations distinct.'],62,380,1150,23,17)
        link(c,'Data: MedSec-25 · Analysis and model qualifications: project repository',DATA,62,611,700)
        link(c,'Authentication model experiment',AUTH,850,611,360)
    elif i==2:
        node(c,'Normal + trial VMs','Separate source IPs; fixed RTSP relays',60,163,295,112)
        node(c,'OpenWrt VM','Auth gateway + logs + C score + firewall\n1 vCPU / 128 MiB router',435,163,365,112)
        node(c,'Physical camera','Checks camera ID/PW\nRTSP stream only after authentication',880,163,340,112)
        arrow(c,355,219,435,219);arrow(c,800,219,880,219)
        node(c,'Host episode builder','Audit → 9 episode features\n10 s idle boundary',60,341,255,124)
        node(c,'OpenWrt C scorer','9 inputs → logistic score\nSame router VM as above',365,341,255,124)
        node(c,'Operator dashboard','Review ML alert → source IP\nand bounded TTL approval',670,341,255,124)
        node(c,'IP enforcement','Stops trial; normal protected\nExisting + new access blocked',975,341,245,124)
        arrow(c,600,275,188,341);arrow(c,315,403,365,403);arrow(c,620,403,670,403);arrow(c,925,403,975,403)
        text(c,'Native scoring and enforcement run inside OpenWrt. Episode aggregation and video decoding run on the host.',62,518,1140,23)
        text(c,'Traffic inference alone stays observational in the new integration lab; WBS16 profile/rule policy is separate.',62,584,1140,18,color=MUTE)
        link(c,'Physical implementation and architecture',CODE,62,620,1100)
    elif i==3:
        renderPDF.draw(chart,c,72,PH-465)
        text(c,'80% fewer false alerts: 20 → 4. Profile recovers 2/4 sessions after filtering had lost all four.',62,477,1140,24,'Bold',TEAL)
        text(c,'Recon was missed. Normal-flow tree flags: 129/4,240. Profile-only normal flags: 0/4,240.',62,548,1140,20)
        text(c,'2.21 benign hours only. The reported 43.4 false alerts/day is an extrapolation, not a measured day.',62,588,1140,17,color=MUTE)
        link(c,'Source: immutable main 822c259 · results/final/three_configs_B.csv',FINAL,62,626,1140)
    elif i==4:
        cards=[('Frozen Run B','Independent final offline trace','4 false alerts; 2/4 sessions\nWrong response action still occurred.'),('Team KIT report','WBS15 live integration report','25 normal tasks; 0 blocks/quarantines\nProfile caused camera quarantine.'),('Physical extension','Fresh home-lab packets and video','6/6 functional acceptance checks\nML-linked selective block + release.')]
        for j,(a,b,d) in enumerate(cards):
            x=60+j*397;box(c,x,164,378,248);text(c,a,x+18,184,342,26,'Bold');text(c,b,x+18,235,340,17,color=MUTE);text(c,d,x+18,290,340,22)
        text(c,'Do not combine these into one accuracy or latency score.',62,453,1140,27,'Bold',TEAL)
        text(c,'KIT: reconnaissance missed; password guessing produced an ML alert (~50 s), while fast lateral/exfiltration response came from the device profile. Raw KIT logs have not been received for independent audit.',62,511,1140,20)
        link(c,'Team-reported KIT results (access may be required)',KIT,62,620,600)
        link(c,'Physical six-check evidence',ACCEPT,750,620,450)
    elif i==5:
        text(c,'Choose ONE 90-second demonstration. Use a frozen video if the live environment fails.',62,136,1140,23,color=TEAL)
        boxes=[('00–20 s','Authenticate','Normal viewer live; trial initially black.\nCorrect camera ID/PW → trial video.'),('20–60 s','Show evidence','Bounded failed logins → audit logs →\ncompleted episode → native-C ML alert.'),('60–90 s','Approve and verify','Approve trial IP block; normal continues.\nRelease + reauthenticate → trial returns.')]
        for j,(a,b,d) in enumerate(boxes):
            x=60+j*397;box(c,x,204,378,215);text(c,a,x+18,222,340,18,'Bold',TEAL);text(c,b,x+18,261,340,27,'Serif');text(c,d,x+18,315,340,19)
        text(c,'Physical proof already recorded as test evidence: 6 failed attempts → score 0.985 (>0.90), about 10.16 s after the last attempt; existing RTSP receiver stopped and kernel drops increased.',62,459,1140,21)
        text(c,'Team default remains VM recording (WBS18). Physical substitution requires team agreement. Saved scenario re-inference is labeled REPLAY; VM HTTP fixture is not camera video.',62,550,1140,18,color=MUTE)
        link(c,'On prepared laptop: http://127.0.0.1:8883/ → Physical camera → full console', 'http://127.0.0.1:8883/',62,620,1140)
    elif i==6:
        bullets(c,['Separate observation from response: ML predictions, authentication rules and device-profile exceptions have different meanings.','Preserve availability: use bounded, operator-approved viewer blocks; reserve whole-device quarantine for a justified device-profile event.','Expose uncertainty: weak domain transfer, sparse attacks and missed Recon remain visible in the interface and report.'],62,160,1130,28,26)
        box(c,60,487,1158,113)
        text(c,'Social value to test next',82,502,1090,18,'Bold',TEAL)
        text(c,'Fewer unnecessary monitoring interruptions and clearer operator decisions for resource-constrained sites.',82,536,1090,25)
        text(c,'Hypothesis, not measured clinical benefit. Next: school hotspot rehearsal, independent sessions and stakeholder feedback.',62,619,1140,16,color=MUTE)
    elif i==7:
        link(c,'SOURCE CODE · github.com/dodon7867-droid/medical-iot-lightweight-nids',BASE,62,161,1140,22)
        link(c,'PHYSICAL EXTENSION · branch physical-camera-nids · Draft PR #2',CODE,62,215,1140,22)
        link(c,'DATASET · MedSec-25 IoMT Cybersecurity Dataset (Kaggle)',DATA,62,269,1140,22)
        link(c,'FINAL TABLES · immutable main 822c259 · results/final/',FINAL,62,323,1140,22)
        text(c,'VIEW THE DEMO',62,398,1140,18,'Bold',TEAL)
        bullets(c,['On the prepared laptop, start the lab services and open http://127.0.0.1:8883/.','Choose Physical camera → full console; use the private local operator link to sign in.','External viewers: inspect GitHub evidence and this PDF. Localhost is not a public video link.'],62,437,1140,21,13)
        text(c,'Recording URL: pending WBS18. Add the final frozen video and a tested access link before submission.',62,615,1140,17,color=RED)
    elif i==8:
        bullets(c,['Three traffic heads share 7 numeric flow features. Flood includes MQTT/server categories; Guess targets dataset password-guess patterns; Stage covers lateral movement, exfiltration and reconnaissance. These labels do not establish intent.','Current K=100 trees: 105 / 23 / 323 nodes; C headers total 3,843 bytes. Python/C agreement on 60,000 rows is implementation parity, not accuracy.','Fourth model: logistic regression over 9 RTSP authentication-episode features. Aggregation is host-side; scoring is native C on OpenWrt. Threshold 0.90; idle completion 10 s.','Controlled episodes: 24 train / 8 validation / 12 holdout; 5/6 guessing detected, 0/6 normal alerts, 3/12 uncertain. Counts-only LR has the same aggregate result; added-feature benefit is unproven.'],62,145,1140,22,19)
        link(c,'Reproducible authentication experiment and qualification files',AUTH,62,622,1140)
    elif i==9:
        text(c,'Why “held 2/4 sessions, delay 0 s” does not mean instant correct detection',62,145,1140,28,'Bold',TEAL)
        bullets(c,['A benign flow triggered a camera-source block before later lateral/exfiltration sessions began.','The offline scorer counts a session as held when its start overlaps an existing source block; it clips negative delay to zero.','Filters: 1 action / 1 wrong action. Profile configuration: 3 actions / 1 wrong action. Both report held 2/4 and zero median delay.','Do not claim a zero-second ML response. KIT quarantine timing (reported ≤4 s) also includes a different test, profile policy and manual timing.'],62,231,1140,25,22)
        link(c,'Audit the response scorer: src/s11_response.py',RESP,62,616,1140)
    else:
        items=[('9 / 11 / 17 · Minwoo','Integrated console + physical checks + final-result figures complete; school rehearsal remains.'),('13 / 15 · Dohoon','Final tables and KIT report received; request public sanitized raw logs and align password-guess response wording.'),('16 · Geonsik','Keep camera-origin off-profile policy distinct from external alert-only labels; verify repeated non-actions are audited.'),('18 / 19 · Team handoff','Record one 90 s path, freeze the video/link, integrate English PDF and rehearse without reading a script.')]
        yy=153
        for a,b in items:
            text(c,a,62,yy,345,21,'Bold',TEAL);h=text(c,b,437,yy,770,21);yy+=max(h,60)+29
        text(c,'School acceptance: same hotspot → camera IP → TCP 554 → both authenticated streams → selective block → recovery. Actual iPhone 14 Pro field test remains pending.',62,573,1140,20,color=RED)
    c.showPage()
c.save()

for pdfname,prefix in [('presentation.pdf','slide'),('WBS17_RunB_final.pdf','chart')]:
    d=pymupdf.open(O/pdfname)
    for i,p in enumerate(d):
        pix=p.get_pixmap(matrix=pymupdf.Matrix(1,1),alpha=False)
        pix.save(O/f'{prefix}-{i+1:02d}.png')
    d.close()
sources={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in [F/'three_configs_B.csv',F/'response_B.csv',F/'stages_B.csv',E/'physical_ml_acceptance.json',E/'gateway_vm_acceptance.json']}
(O/'evidence_manifest.json').write_text(json.dumps({'date_kst':'2026-12-09','main_revision':REV,'run_B_reexecuted':False,'main_model_headers_changed':False,'main_slide_seconds':times,'main_total_seconds':sum(times),'buffer_seconds':25,'sources_sha256':sources,'recording_pending':True,'school_field_test_pending':True},indent=2)+'\n',encoding='utf-8')
(O/'speaker-cues.txt').write_text('MEDSEC · 5-MINUTE DELIVERY PLAN · ENGLISH DRAFT\n\n'+'\n\n'.join(f'{i+1}. {titles[i]} [{times[i]} s]\nCues: '+ ' / '.join(notes[i]) for i in range(8))+'\n\nMain content: 275 seconds. Buffer: 25 seconds. Appendices are Q&A only.\n\nDemo: choose one path. Team default is VM recording; physical substitution needs agreement. Show actual live traffic as LIVE, saved-feature re-inference as REPLAY. Never label an HTTP fixture as physical video. Leave the 10-second completion gap visible or mark any time cut. Freeze video and add its URL before submission.\n',encoding='utf-8')
(O/'README.txt').write_text('2026-12-09 영문 발표 초안\n\npresentation.pdf: 본문 8장(4분 35초)+질의응답 부록 3장. 25초 버퍼.\n기존 팀 HTML을 대체 확정한 자료가 아니라, 최종 결과와 검증 범위를 맞춘 검토용 PDF입니다.\nWBS17_RunB_final.svg/pdf 및 chart-01.png: 동결된 Run B CSV 기반 도표.\n기존 12/5 초안은 보존했습니다. Run B 재실행·main 헤더 수정은 하지 않았습니다.\nWBS15 수치는 팀 보고, 실물 검증은 별도 실제 경로 시험, 오프라인 수치는 별도 최종 평가입니다.\n\n제출 전: 팀 시연 경로 확정, 녹화/URL 추가, 학교 핫스팟 시험, 영문 발표 리허설이 필요합니다.\n',encoding='utf-8')
print(json.dumps({'output':str(O),'main_slides':8,'appendices':3,'main_seconds':sum(times),'pdf_bytes':(O/'presentation.pdf').stat().st_size,'rendered_pages':11},ensure_ascii=False))
