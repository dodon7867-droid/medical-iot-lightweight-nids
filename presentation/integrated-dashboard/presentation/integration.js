(() => {
 const p=new URLSearchParams(location.search), physical=p.get('environment')==='physical';
 const slide=document.getElementById('slide-6'), container=slide.querySelector('.slide-inner') || slide.firstElementChild;
 const links=document.createElement('div');links.className='integration-links';
 for(const [name,href] of [['Physical RTSP camera','?environment=physical#slide-6'],['Virtual lab / recorded scenarios','?mode=live#slide-6'],['Integration guide','/guide'],['Real HTTP probe','/virtual-probe']]){
  const a=document.createElement('a');a.textContent=name;a.href=href;links.append(a);
 }
 container.append(links);
 if(!physical)return;
 slide.querySelector('.op-subject').textContent='Physical camera · Live operations';
 slide.querySelector('.op-toolbar').style.display='none';
 document.getElementById('dash-heading').textContent='Physical camera · RTSP authentication';
 const panel=document.createElement('div');panel.className='physical-panel';
 const head=document.createElement('header');head.textContent='REAL CAMERA / OpenWrt authentication log / Native C ML / Operator-approved IP block';
 const full=document.createElement('a');full.href='/camera-console';full.target='_blank';full.rel='noopener';full.textContent='Open full console';head.append(full);
 const back=document.createElement('a');back.href='?mode=live#slide-6';back.textContent='Virtual lab';head.append(back);
 const frame=document.createElement('iframe');frame.title='Authenticated physical camera console';frame.src='/camera-console';
 panel.append(head,frame);container.style.position='relative';container.append(panel);
 // Physical history is owned by its authenticated console, never the virtual feed.
 document.getElementById('dash-mode').disabled=true;
})();

(() => {
 if(new URLSearchParams(location.search).get('trends')==='1')return;
 const page=document.getElementById('slide-7'),body=page.querySelector('.slide-body');
 body.style.position='relative';body.style.height=body.offsetHeight+'px';for(const child of body.children){child.style.display='none';}const holder=document.createElement('div');holder.innerHTML="<style>\n.final-summary{position:absolute;inset:0;z-index:12;background:var(--paper,#fff);padding:0;overflow:auto;color:#28464e}\n.final-summary h1{font:550 45px/1.1 \"STIX Two Text\",Georgia,serif;letter-spacing:-.03em;margin:12px 0 20px}\n.final-summary .final-top{font:600 16px system-ui;color:#476269}.final-summary table{border-collapse:collapse;width:100%;font:21px/1.4 system-ui;margin:12px 0 18px}\n.final-summary td,.final-summary th{padding:10px 12px;border-bottom:1px solid #c9d7d8;text-align:left}.final-summary th{font-size:17px;background:#edf4f3}\n.final-summary p{font:19px/1.45 system-ui;margin:12px 0}.final-summary .limit{font-size:16px;color:#6b5650;border-top:1px solid #d6dede;padding-top:12px}\n.final-summary nav{display:flex;gap:22px;font:15px system-ui}.final-summary a{color:#176e76}\n@media print{#slide-7 .slide-body>*:not(.final-summary){display:none}.final-summary{position:relative!important;overflow:visible!important}}\n</style><section class=\"final-summary\" aria-label=\"Final evaluation and operational findings\"><div class=\"final-top\">Final evaluation · Frozen K=100 models · recording B</div><h1>Profiles recover coverage that alert filters lose</h1><table><thead><tr><th>Configuration</th><th>False alerts in 2.21 benign hours</th><th>Attack sessions detected</th></tr></thead><tbody><tr><td>1 trees</td><td>20</td><td>2/4</td></tr><tr><td>2 + filters</td><td>4</td><td>0/4</td></tr><tr><td>3 + profile</td><td>4</td><td>2/4</td></tr></tbody></table>\n<p><b>The profile recovered movement and exfiltration.</b> These two detections came from communication-profile violations, not learned attack labels. Reconnaissance was missed.</p>\n<p><b>Live KIT, separate test:</b> the final normal scenario had 0 blocks and 0 quarantines. Camera-origin profile violations caused isolation within the reported 4-second observation. ML login guessing alerted after about 50 seconds.</p>\n<p><b>Physical RTSP, separate extension:</b> a fresh native-C authentication-model alert supported an operator-approved block. An independent receiver stopped while the normal viewer continued.</p>\n<p class=\"limit\">Limits: response replay still had one benign-triggered block. Its reported 0-second hold delay includes a source held before the attack, so it is not zero-latency detection. Short lab recordings do not establish field accuracy. School hotspot testing remains open.</p>\n<nav><a href=\"https://github.com/dodon7867-droid/medical-iot-lightweight-nids/blob/822c259c7419e91f95c237cc6da7e1d38327c420/results/final/three_configs_B.csv\">Frozen run B results</a><a href=\"https://docs.google.com/document/d/1-L1KuCDLjEE1mY95ItYHNPknJFphHNhBZjDaUBkpSIQ/edit\">Live KIT report</a><a href=\"/guide\">Evidence and limitations</a><a id=\"open-original-trends\" href=\"?mode=live&trends=1#slide-7\">Alert-trend appendix</a></nav></section>";
 while(holder.firstChild)body.append(holder.firstChild);
 const p=document.getElementById('slide-8').querySelector('.slide-body');
 p.style.position='relative';const links=document.createElement('p');links.style.cssText='position:absolute;right:0;top:16px;max-width:520px;font:16px/1.5 system-ui;display:flex;flex-wrap:wrap;justify-content:flex-end';
 for(const [label,url] of [['Project code','https://github.com/dodon7867-droid/medical-iot-lightweight-nids'],['Frozen final results',"https://github.com/dodon7867-droid/medical-iot-lightweight-nids/blob/822c259c7419e91f95c237cc6da7e1d38327c420/results/final"],['Reproduction and demo instructions','/guide']]){
  const a=document.createElement('a');a.textContent=label;a.href=url;a.style.marginRight='20px';links.append(a);
 }p.append(links);
})();
