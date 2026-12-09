'use strict';
const nativeHeading=document.createElement('h2');nativeHeading.textContent='Actual live model verdicts';
const nativeStatus=document.createElement('p');nativeStatus.textContent='Observe mode: raw ML verdicts do not authorize automatic firewall actions. Independent WBS16 profile and connection rules remain active.';
const nativeOutput=document.createElement('pre');nativeOutput.textContent='Connecting to native C inference…';
document.body.append(nativeHeading,nativeStatus,nativeOutput);
async function readNative(){
 try{const r=await fetch('/api/verdicts',{cache:'no-store'}),s=await r.json();if(!r.ok)throw Error(s.error||'Feed unavailable');
  nativeOutput.textContent=JSON.stringify({...s,returned_verdicts:s.verdicts.length,verdicts:s.verdicts.slice(-8)},null,2);
 }catch(e){nativeOutput.textContent=e.message;}
}
readNative();setInterval(readNative,5000);
for(const b of document.querySelectorAll('[data-probe]')) b.addEventListener('click',async()=>{
 const buttons=[...document.querySelectorAll('button')],out=document.getElementById('out');buttons.forEach(x=>x.disabled=true);
 try{
  const s=await(await fetch('/api/operator',{cache:'no-store'})).json();
  if(!s.fresh||!s.token)throw Error('Fresh virtual lab connection required');
  out.textContent='Sending real, bounded traffic from the test VM…';
  const r=await fetch('/api/probe',{method:'POST',headers:{'Content-Type':'application/json','X-NIDS-Token':s.token},body:JSON.stringify({probe:b.dataset.probe})});
  const value=await r.json();if(!r.ok||!value.ok)throw Error(value.error||'Probe failed');out.textContent=value.message;
 }catch(e){out.textContent=e.message;}finally{buttons.forEach(x=>x.disabled=false);}
});
