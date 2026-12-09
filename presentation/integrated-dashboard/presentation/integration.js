'use strict';
(() => {
  const params=new URLSearchParams(location.search),slide=document.getElementById('slide-6');
  const physical=params.get('environment')==='physical'||(!params.has('mode')&&params.get('environment')!=='virtual');
  const container=slide.querySelector('.slide-inner')||slide.firstElementChild;
  const links=document.createElement('nav');links.className='integration-links';links.setAttribute('aria-label','Explicit demonstration environment');
  for(const [label,url] of [['Physical camera','?environment=physical#slide-6'],['Virtual KIT / saved scenarios','?environment=virtual#slide-6'],['Team guide','/guide']]){const a=document.createElement('a');a.textContent=label;a.href=url;links.append(a);}
  const header=slide.querySelector('.op-header');(header||container).append(links);
  if(physical){
    // Keep source DOM IDs for the original deck, but prevent keyboard and
    // accessibility navigation into the virtual dashboard behind the iframe.
    for(const old of slide.querySelectorAll('.op-main,.op-review,.op-ledger')){old.inert=true;old.setAttribute('aria-hidden','true');}
    slide.querySelector('.op-subject').textContent='Physical camera · Reviewed access';
    slide.querySelector('.op-toolbar').style.display='none';document.getElementById('dash-heading').textContent='Camera access monitor';document.getElementById('dash-mode').disabled=true;
    const panel=document.createElement('section');panel.className='physical-panel';panel.setAttribute('aria-label','Actual physical-camera demonstration');
    const title=document.createElement('header');title.append(document.createTextNode('Actual RTSP authentication · OpenWrt C model · Reviewed IP response'));
    for(const [label,url] of [['Open full monitor','/live-console'],['Advanced console','/camera-console']]){const a=document.createElement('a');a.textContent=label;a.href=url;a.target='_blank';a.rel='noopener';title.append(a);}
    panel.append(title);
    if(['http:','https:'].includes(location.protocol)&&['localhost','127.0.0.1'].includes(location.hostname)){
      const frame=document.createElement('iframe');frame.title='Live physical camera access monitor';frame.src='/live-console?embed=1';frame.loading='lazy';panel.append(frame);
      const notify=()=>frame.contentWindow?.postMessage({type:'medsec-visibility',active:slide.classList.contains('active')},location.origin);
      frame.addEventListener('load',notify);new MutationObserver(notify).observe(slide,{attributes:true,attributeFilter:['class']});
    }else{
      const p=document.createElement('p');p.style.cssText='font:24px/1.6 Inter,system-ui;padding:25px';p.textContent='Live camera access requires the prepared local service. Open http://127.0.0.1:8883/ and restore the private operator session. This offline file does not contain or simulate a camera stream.';panel.append(p);
    }
    container.style.position='relative';container.append(panel);
  }
  const result=document.querySelector('#slide-7 .final-summary'),history=document.querySelector('#slide-7 .source-history');
  if(params.get('trends')==='1'){
    result.hidden=true;history.hidden=false;
    const note=document.createElement('p');note.style.cssText='font:15px Inter,system-ui;color:#0d4f57;margin:5px 0';
    note.textContent='Recorded-trend appendix · saved scenarios retain original timestamps. This chart is not the final Run B evaluation.';history.prepend(note);
    window.dispatchEvent(new Event('resize'));
  }
})();
