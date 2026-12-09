 'use strict';
(() => {
 const params=new URLSearchParams(location.search),slide=document.getElementById('slide-6'),container=slide.querySelector('.slide-inner')||slide.firstElementChild,header=slide.querySelector('.op-header'),toolbar=slide.querySelector('.op-toolbar');
 let physical=params.get('environment')!=='virtual',connectedScenarios=false;
 const originalHeading=document.getElementById('dash-heading').textContent;
 const trends=toolbar.querySelector('a[href="#slide-7"]');if(trends)trends.href='?environment=virtual&trends=1#slide-7';
 const old=[...slide.querySelectorAll('.op-main,.op-review,.op-ledger')];
 const nav=document.createElement('nav');nav.className='integration-links';nav.setAttribute('aria-label','Demonstration workspace');
 const camera=document.createElement('button'),models=document.createElement('button');camera.textContent='Camera access';models.textContent='Repeat ML scenarios';camera.type=models.type='button';
 nav.append(camera,models);const guide=document.createElement('a');guide.textContent='Team guide';guide.href='/guide';nav.append(guide);header.append(nav);
 const panel=document.createElement('section');panel.className='physical-panel';panel.setAttribute('aria-label','Actual physical-camera demonstration');
 const title=document.createElement('header');title.textContent='Actual RTSP authentication · OpenWrt C model · Reviewed IP response';
 const full=document.createElement('a');full.textContent='Open full monitor';full.href='/live-console';full.target='_blank';full.rel='noopener';title.append(full);panel.append(title);
 let frame=null;
 if(['http:','https:'].includes(location.protocol)&&['localhost','127.0.0.1'].includes(location.hostname)){frame=document.createElement('iframe');frame.title='Live physical camera access monitor';frame.src='/live-console?embed=1';frame.loading='lazy';panel.append(frame);}
 else{const p=document.createElement('p');p.textContent='Start the prepared local service at http://127.0.0.1:8883/ for actual camera access.';panel.append(p);}
 container.style.position='relative';container.append(panel);
 const notice=document.createElement('p');notice.className='scenario-provenance';notice.textContent='Repeatable model checks · 03/06 Stage, 04 Flood, 05 Guess · saved feature rows are re-inferred by native C on OpenWrt. REPLAY is not a new physical attack; Policy examples are separate.';toolbar.parentElement.append(notice);
 function notify(){frame?.contentWindow?.postMessage({type:'medsec-visibility',active:physical&&slide.classList.contains('active')},location.origin);}
 frame?.addEventListener('load',notify);new MutationObserver(notify).observe(slide,{attributes:true,attributeFilter:['class']});
 function select(value){
   physical=value;panel.hidden=!physical;notice.hidden=physical;toolbar.style.display=physical?'none':'';
   for(const e of old){e.inert=physical;e.setAttribute('aria-hidden',String(physical));e.style.visibility=physical?'hidden':'';}
   document.getElementById('dash-heading').textContent=physical?'Camera access monitor':'Repeatable model scenarios';
   slide.querySelector('.op-subject').textContent=physical?'Physical camera · Reviewed access':'Model evidence · Repeat scenarios and inspect alerts';
   camera.setAttribute('aria-pressed',String(physical));models.setAttribute('aria-pressed',String(!physical));document.getElementById('dash-mode').disabled=physical;
   if(!physical&&!connectedScenarios&&location.protocol!=='file:'){connectedScenarios=true;const source=document.getElementById('dash-mode');source.value='live';source.dispatchEvent(new Event('change',{bubbles:true}));}
   notify();
 }
 camera.addEventListener('click',()=>select(true));models.addEventListener('click',()=>select(false));select(physical);
 const result=document.querySelector('#slide-7 .final-summary'),history=document.querySelector('#slide-7 .source-history');
 if(params.get('trends')==='1'){result.hidden=true;history.hidden=false;const note=document.createElement('p');note.className='scenario-provenance';note.textContent='Recorded / repeated scenario trends · original event times remain unchanged. Not the frozen final Run B evaluation.';history.prepend(note);window.dispatchEvent(new Event('resize'));}
})();
