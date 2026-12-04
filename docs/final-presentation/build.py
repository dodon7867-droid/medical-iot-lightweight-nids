"""Render one English content source to a local lecture-style HTML and PDF draft."""
import argparse
import html
import json
from pathlib import Path
import re
import shutil
from reportlab.pdfgen import canvas
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.lib.colors import HexColor,white
from reportlab.platypus import Paragraph
from reportlab.lib.styles import ParagraphStyle

parser=argparse.ArgumentParser();parser.add_argument('--content',type=Path,required=True);parser.add_argument('--output',type=Path,required=True)
args=parser.parse_args();O=args.output;O.mkdir(parents=True,exist_ok=True);data=json.loads(args.content.read_text(encoding='utf-8-sig'))
main=data['main_slides'];appendices=data.get('appendix_slides',[]);slides=main+appendices
assert len(main)==7 and sum(s['seconds'] for s in main)==275
for weight,file,linuxfile in [('Regular','arial.ttf','DejaVuSans.ttf'),('Bold','arialbd.ttf','DejaVuSans-Bold.ttf')]:
    candidates=[Path('C:/Windows/Fonts')/file,Path('/usr/share/fonts/truetype/dejavu')/linuxfile]
    font=next((p for p in candidates if p.exists()),None)
    if font is None:raise RuntimeError('Install Arial or DejaVu Sans fonts to render the PDF')
    pdfmetrics.registerFont(TTFont('Deck'+weight,str(font)))
BLUE='#628CF5';NAVY='#201D30';INK='#1A1A1A';MUTED='#64686B';TEAL='#087E80'
W,H=960,540
def strings(values):
    if isinstance(values,str):return [values]
    if isinstance(values,dict):return [str(k)+': '+str(v) for k,v in values.items()]
    return [str(x) if not isinstance(x,dict) else ' · '.join(str(v) for v in x.values()) for x in values or []]
def ptext(c,text,x,y,width,size=18,bold=False,color=INK,maxheight=None):
    style=ParagraphStyle('deck',fontName='DeckBold' if bold else 'DeckRegular',fontSize=size,leading=size*1.32,textColor=HexColor(color),spaceAfter=0)
    paragraph=Paragraph(html.escape(str(text)),style);_,height=paragraph.wrap(width,H)
    if maxheight and height>maxheight:raise ValueError('Text exceeds allotted slide area: '+str(text)[:80])
    paragraph.drawOn(c,x,H-y-height);return height
def rect(c,x,y,w,h,fill='#F7F9FE'):
    c.setFillColor(HexColor(fill));c.setStrokeColor(HexColor('#CEDBFC'));c.roundRect(x,H-y-h,w,h,8,fill=1,stroke=1)
def arrow(c,x1,y1,x2,y2,color=BLUE):
    c.setStrokeColor(HexColor(color));c.setFillColor(HexColor(color));c.setLineWidth(2);c.line(x1,H-y1,x2,H-y2)
    import math
    angle=math.atan2(y2-y1,x2-x1);length=8;side=4
    path=c.beginPath();path.moveTo(x2,H-y2);path.lineTo(x2-length*math.cos(angle)+side*math.sin(angle),H-(y2-length*math.sin(angle)-side*math.cos(angle)));path.lineTo(x2-length*math.cos(angle)-side*math.sin(angle),H-(y2-length*math.sin(angle)+side*math.cos(angle)));path.close();c.drawPath(path,fill=1,stroke=0)
def diagram(c):
    rows=[('Network Flow','C classifiers','ML prediction'),('RTSP response','Auth audit log','Count-rule warning')]
    for i,row in enumerate(rows):
        yy=190+i*96
        for j,label in enumerate(row):
            xx=482+j*136;rect(c,xx,yy,124,58);ptext(c,label,xx+9,yy+12,106,15,bold=True)
            if j<2:arrow(c,xx+124,yy+29,xx+136,yy+29)
    ptext(c,'Operator reviews evidence → IP/TTL enforcement',482,402,396,17,bold=True,color=TEAL)
def evidence(c):
    rows=[('Unauthenticated viewer','Video denied'),('Correct camera account','Video received'),('Approved IP block','Existing receiver stopped'),('Protected normal viewer','Frames continued')]
    ptext(c,'Observed in the physical-camera lab',480,183,390,17,bold=True)
    yy=222
    for left,right in rows:
        ptext(c,left,480,yy,208,15);ptext(c,right,700,yy,190,15,bold=True,color=TEAL)
        c.setStrokeColor(HexColor('#E3E6EF'));c.line(480,H-yy-36,900,H-yy-36);yy+=53
def feature_chart(c):
    for yy,label,value in [(211,'Flood: w60_flows',75.27),(303,'Guess: Flow IAT Min',93.58)]:
        ptext(c,label,485,yy-28,395,17,bold=True);c.setFillColor(HexColor('#EFF4FE'));c.rect(485,H-yy-22,360,22,fill=1,stroke=0)
        c.setFillColor(HexColor(BLUE));c.rect(485,H-yy-22,360*value/100,22,fill=1,stroke=0);ptext(c,f'{value:.2f}%',850,yy-1,75,15,bold=True)
    ptext(c,'Candidate impurity importance; noncausal and development-only',485,388,405,13,color=MUTED)
def footer_sources(slide):
    notes=slide.get('source_notes',[]);result=[]
    for n in notes:
        if isinstance(n,str):result.append((n,n))
        else:result.append((n.get('label','Source'),n.get('url','')))
    return result

pdf=O/'presentation.pdf';c=canvas.Canvas(str(pdf),pagesize=(W,H));c.setTitle('Selective Camera Access Control — Final Presentation Draft');c.setAuthor('AI and Security Technology project')
for index,slide in enumerate(slides):
    c.setFillColor(white);c.rect(0,0,W,H,fill=1,stroke=0)
    c.setFillColor(HexColor(BLUE));c.rect(46,H-39,38,4,fill=1,stroke=0)
    title=slide['title'];title_height=ptext(c,title,46,54,870,32,bold=True,maxheight=94)
    y=70+title_height;headline=slide.get('headline','')
    if headline:y+=ptext(c,headline,46,y,865,21,bold=True,color=NAVY,maxheight=85)+15
    body=strings(slide.get('body',[]));special=index in (2,3,4) and index<len(main)
    width=405 if special else 860
    for point in body:
        height=ptext(c,point,48,y,width,17 if index<len(main) else 15,maxheight=150)
        y+=height+13
    if special:
        if index==2:feature_chart(c)
        elif index==3:diagram(c)
        else:evidence(c)
    if y>460:raise ValueError(f'Slide {index+1} body overflows: {y}')
    c.setStrokeColor(HexColor('#E3E6EF'));c.line(46,51,914,51)
    c.setFont('DeckRegular',9);c.setFillColor(HexColor(MUTED))
    references=footer_sources(slide)
    ref_text='Sources: '+' | '.join(label for label,_ in references) if references else 'Source: project evidence and implementation'
    c.drawString(46,36,ref_text[:145])
    xx=46
    for label,url in references:
        if url.startswith(('http:','https:')):c.linkURL(url,(xx,31,min(xx+190,900),46),relative=0,thickness=0)
        xx+=195
    c.drawRightString(914,18,f'{index+1}/{len(slides)}   '+('MAIN' if index<len(main) else 'APPENDIX')+'   Draft · evidence limits apply')
    c.showPage()
c.save()

def e(text):return html.escape(str(text))
sections=[]
for index,slide in enumerate(slides):
    body=''.join('<p>'+e(point)+'</p>' for point in strings(slide.get('body',[])))
    visual=''
    if index==2:
        visual='<div class="visual">'+''.join(f'<div class="bar-label">{label}</div><div class="bar-track"><span style="width:{value}%"></span></div><p class="bar-value">{value:.2f}%</p>' for label,value in [('Flood: w60_flows',75.27),('Guess: Flow IAT Min',93.58)])+'<small>Impurity importance · development candidate · noncausal</small></div>'
    elif index==3:
        visual='<div class="visual flow">'+''.join('<div class="flow-row">'+'<b> → </b>'.join('<span>'+s+'</span>' for s in row)+'</div>' for row in [('Network Flow','C classifiers','ML prediction'),('RTSP response','Auth audit log','Count-rule warning')])+'<p>Operator review → IP / TTL enforcement</p></div>'
    elif index==4:
        visual='<div class="visual"><h3>Verified lab behavior</h3><table>'+''.join('<tr><td>'+a+'</td><th>'+b+'</th></tr>' for a,b in [('Unauthenticated viewer','Video denied'),('Correct camera account','Video received'),('Approved IP block','Receiver stopped'),('Protected normal viewer','Frames continued')])+'</table><small>Recorded acceptance results; not a live video replay</small></div>'
    refs=' · '.join('<a href="'+e(url)+'" target="_blank" rel="noopener">'+e(label)+'</a>' if url.startswith(('http:','https:')) else e(label) for label,url in footer_sources(slide))
    sections.append(f'<section class="slide {"active" if index==0 else ""}" data-main="{str(index<len(main)).lower()}" data-seconds="{slide.get("seconds",0)}" aria-label="{index+1}: {e(slide["title"])}"><div class="kicker">AI AND SECURITY TECHNOLOGY · FINAL PROJECT DRAFT</div><h1>{e(slide["title"])}</h1><h2>{e(slide.get("headline",""))}</h2><div class="content {"split" if visual else ""}"><div>{body}</div>{visual}</div><footer><span>{refs}</span><span>{index+1} / {len(slides)} · {"MAIN" if index<len(main) else "APPENDIX"}</span></footer></section>')
notes=json.dumps([strings(s.get('speaker_cues',[])) for s in slides],ensure_ascii=False).replace('</',r'<\/')
titles=json.dumps([s['title'] for s in slides],ensure_ascii=False).replace('</',r'<\/')
template='''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Selective Camera Access Control · Final draft</title><style>
:root{--blue:#628CF5;--navy:#201D30;--ink:#1A1A1A;--muted:#64686B;--line:#E3E6EF}*{box-sizing:border-box}html,body{margin:0;height:100%;font-family:Arial,"Segoe UI",sans-serif;background:#E9EBF0;color:var(--ink);overflow:hidden}#stage{position:fixed;inset:0 0 62px;overflow:hidden}#canvas{position:absolute;width:1920px;height:1080px;transform-origin:0 0;background:white}.slide{position:absolute;inset:0;width:1920px;height:1080px;display:none;padding:80px 94px 100px;background:white;overflow:hidden}.slide.active{display:block}.kicker{font-size:21px;letter-spacing:.12em;color:var(--blue);font-weight:700;border-left:8px solid var(--blue);padding-left:16px}h1{font-size:64px;color:var(--navy);line-height:1.12;margin:36px 0 22px;max-width:1700px}h2{font-size:40px;line-height:1.26;margin:0 0 34px;color:var(--navy);font-weight:600}.content{font-size:34px;line-height:1.4;display:grid;gap:58px}.content.split{grid-template-columns:1fr 1fr}.content p{margin:0 0 26px}.visual{padding:16px 0}.visual small{font-size:24px;color:var(--muted)}.bar-label{font-size:33px;margin:10px 0 12px}.bar-track{height:44px;background:#EFF4FE;max-width:680px}.bar-track span{height:100%;display:block;background:var(--blue)}.bar-value{font-size:30px;font-weight:700}.flow-row{display:flex;align-items:center;gap:12px;margin:24px 0 60px;font-size:29px}.flow-row span{border-bottom:3px solid var(--blue);padding:16px 0}.flow p{font-size:31px;color:#087E80}table{border-collapse:collapse;width:100%;font-size:29px}td,th{padding:23px 10px;border-bottom:1px solid var(--line);text-align:left}th{color:#087E80}h3{font-size:34px}footer{position:absolute;bottom:38px;left:94px;right:94px;border-top:1px solid var(--line);padding-top:15px;display:flex;gap:40px;justify-content:space-between;font-size:20px;color:var(--muted)}a{color:#4663AE}.toolbar{position:fixed;bottom:0;left:0;right:0;min-height:62px;background:var(--navy);display:flex;align-items:center;justify-content:space-between;gap:10px;padding:8px 16px;color:white;z-index:5}button{font:inherit;cursor:pointer;background:transparent;color:inherit;border:1px solid #77728e;border-radius:5px;padding:8px 12px}button:focus-visible{outline:3px solid var(--blue)}#timer{font-size:23px;font-variant-numeric:tabular-nums}.panel{position:fixed;top:0;bottom:62px;right:0;width:min(420px,100vw);background:white;border-left:1px solid var(--line);padding:24px;overflow:auto;z-index:4;box-shadow:-10px 0 30px #0001}.panel[hidden]{display:none}.panel h2{font-size:26px}.panel p,.panel li{font-size:18px;line-height:1.5}.panel button{color:var(--ink);width:100%;text-align:left;margin:6px 0}.reading{overflow:auto}.reading #stage{position:relative;inset:auto;padding-bottom:80px;overflow:visible}.reading #canvas{position:relative!important;left:0!important;top:0!important;width:100%;height:auto;transform:none!important;background:transparent}.reading .slide{position:relative;display:block;width:min(1200px,100%);height:auto;min-height:650px;margin:24px auto;padding:50px 55px 90px}.reading h1{font-size:40px}.reading h2{font-size:27px}.reading .kicker{font-size:14px}.reading .content{font-size:22px}.reading footer{position:relative;bottom:auto;left:auto;right:auto;margin-top:25px;font-size:14px}.reading .visual{font-size:20px}.reading .bar-label,.reading h3{font-size:24px}.reading table,.reading .flow-row{font-size:20px}@media(max-width:700px){.toolbar{flex-wrap:wrap;font-size:12px;gap:5px}.toolbar button{padding:7px}.reading .slide{padding:30px 20px 60px}.reading .content.split{grid-template-columns:1fr}.reading h1{font-size:30px}.reading h2{font-size:23px}.reading .content{font-size:19px}}
@media print{@page{size:20in 11.25in;margin:0}html,body{overflow:visible;background:white}.toolbar,.panel{display:none!important}#stage,#canvas{position:static!important;inset:auto!important;width:1920px!important;height:auto!important;transform:none!important}.slide{display:block!important;position:relative!important;break-after:page;margin:0!important}.slide:last-child{break-after:auto}}
</style></head><body><main id="stage"><div id="canvas">__SECTIONS__</div></main><aside id="outline" class="panel" hidden><h2>Presentation outline</h2><p>Seven main slides · 275 seconds. Appendices are outside the five-minute talk.</p><div id="outline-items"></div><button id="outline-close">Close</button></aside><aside id="notes" class="panel" hidden><h2>Rehearsal cues</h2><p>Use these prompts to rehearse; do not read a speech script.</p><ul id="cue-list"></ul><button id="notes-close">Close</button></aside><nav class="toolbar" aria-label="Presentation controls"><div><button id="outline-toggle">Outline</button> <button id="notes-toggle">Cues</button> <button id="reading-toggle">Reading view</button> <button id="print">Print</button></div><div><strong id="timer">5:00</strong> <button id="start">Start / pause</button> <button id="reset">Reset timer</button></div><div><button id="prev">Previous</button> <span id="position" aria-live="polite"></span> <button id="next">Next</button></div></nav><script>
'use strict';const cues=__CUES__,titles=__TITLES__;const slides=[...document.querySelectorAll('.slide')],canvas=document.getElementById('canvas');let current=0,remaining=300,running=false,last=0;
function show(index){current=Math.max(0,Math.min(slides.length-1,index));slides.forEach((s,i)=>s.classList.toggle('active',i===current));document.getElementById('position').textContent=`${current+1} / ${slides.length}`;const list=document.getElementById('cue-list');list.replaceChildren();for(const cue of cues[current]){const li=document.createElement('li');li.textContent=cue;list.append(li);}fit();}
function fit(){if(document.body.classList.contains('reading'))return;const stage=document.getElementById('stage'),scale=Math.min(stage.clientWidth/1920,stage.clientHeight/1080);canvas.style.transform=`scale(${scale})`;canvas.style.left=`${(stage.clientWidth-1920*scale)/2}px`;canvas.style.top=`${(stage.clientHeight-1080*scale)/2}px`;}
document.getElementById('prev').onclick=()=>show(current-1);document.getElementById('next').onclick=()=>show(current+1);document.getElementById('print').onclick=()=>window.print();document.getElementById('reading-toggle').onclick=()=>{document.body.classList.toggle('reading');fit();};
for(const name of ['outline','notes']){document.getElementById(name+'-toggle').onclick=()=>document.getElementById(name).hidden=!document.getElementById(name).hidden;document.getElementById(name+'-close').onclick=()=>document.getElementById(name).hidden=true;}
titles.forEach((title,index)=>{const button=document.createElement('button');button.textContent=`${index+1}. ${title}`;button.onclick=()=>{show(index);document.getElementById('outline').hidden=true;};document.getElementById('outline-items').append(button);});
document.getElementById('start').onclick=()=>{running=!running;last=performance.now();};document.getElementById('reset').onclick=()=>{running=false;remaining=300;paintTime();};function paintTime(){const t=Math.max(0,Math.ceil(remaining));document.getElementById('timer').textContent=`${Math.floor(t/60)}:${String(t%60).padStart(2,'0')}`;}
setInterval(()=>{const now=performance.now();if(running){remaining=Math.max(0,remaining-(now-last)/1000);if(!remaining)running=false;paintTime();}last=now;},200);
window.addEventListener('resize',fit);document.addEventListener('keydown',event=>{if(['INPUT','TEXTAREA'].includes(event.target.tagName))return;if(['ArrowRight','PageDown',' '].includes(event.key)){event.preventDefault();show(current+1);}if(['ArrowLeft','PageUp'].includes(event.key)){event.preventDefault();show(current-1);}if(event.key==='Escape'){document.getElementById('outline').hidden=true;document.getElementById('notes').hidden=true;}});show(0);
</script></body></html>'''
page=template.replace('__SECTIONS__',''.join(sections)).replace('__CUES__',notes).replace('__TITLES__',titles)
(O/'index.html').write_text(page,encoding='utf-8');shutil.copyfile(args.content,O/'content.json') if args.content.resolve()!=(O/'content.json').resolve() else None
manifest={'main_slides':len(main),'appendix_slides':len(appendices),'main_seconds':275,'buffer_seconds':25,'language':'English','pdf_pages':len(slides),'source':'content.json','style_reference':'1920x1080 lecture HTML, blue628CF5/navy201D30; new project content','clinical_impact_verified':False,'school_field_tested':False}
(O/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n');print(json.dumps(manifest))
