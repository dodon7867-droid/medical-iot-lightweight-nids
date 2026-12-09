'use strict';
(() => {
const $=id=>document.getElementById(id),C=LiveContract;
const embedded=new URLSearchParams(location.search).get('embed')==='1';
document.documentElement.classList.toggle('embed',embedded);
let bootstrap={authenticated:false,trial_authenticated:false},current=null,chosen=null,pendingAction=null,actionBusy=false,loginBusy=false,pollBusy=false,connected=false,enabled=true,lastBootstrap=0,lastSuccess=0,cooldownUntil=0;
const num=v=>Number.isFinite(Number(v))?Number(v):0;
function put(id,value){$(id).textContent=value;}
function clock(seconds){return seconds?new Date(seconds*1000).toLocaleTimeString('en-GB',{timeZone:'Asia/Seoul',hour12:false}):'—';}
function node(tag,value,cls){const e=document.createElement(tag);e.textContent=value;if(cls)e.className=cls;return e;}
function notice(message,error=false){put('notice',message);$('notice').classList.toggle('error',error);}
async function request(path,body=null,kind='operator'){
  const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),body?60000:12000);
  const headers=body?{'Content-Type':'application/json',...(kind==='trial'?{'X-Test-Token':bootstrap.test_csrf||''}:{'X-CSRF-Token':bootstrap.csrf||''})}:{};
  try{
    const response=await fetch(path,{cache:'no-store',credentials:'same-origin',signal:controller.signal,...(body?{method:'POST',headers,body:JSON.stringify(body)}:{})});
    const value=await response.json();
    if(!response.ok){if(response.status===403)lastBootstrap=0;throw new Error(response.status===403?'Authorization needs refreshing. Restore the operator session for viewing and response.':value.error||'The local service could not complete this request.');}
    return value;
  }catch(error){if(error.name==='AbortError')throw new Error(body?'Response not confirmed. Refresh router state before making another decision; the action is not retried.':'Local service response delayed. Check the console service, then refresh.');if(error instanceof TypeError)throw new Error(body?'Connection interrupted. The action may have reached the router; refresh actual state before another decision. It is not retried.':'Connection interrupted. Refresh to recover the observed state.');throw error;}
  finally{clearTimeout(timer);}
}
async function session(){bootstrap=await request('/api/bootstrap');lastBootstrap=Date.now();}
function source(ip,state){
  if($('show-addresses').checked)return ip||'—';
  if(ip===state.auth?.source_ip)return 'Trial VM';
  if(ip===state.auth?.normal_source_ip)return 'Normal VM';
  if(ip===state.camera)return 'Camera';return 'Other source';
}
function hideImages(){for(const role of ['normal','trial']){$(`${role}-image`).hidden=true;$(`${role}-overlay`).hidden=false;}}
function renderVideo(label,role,state){
  const v=state.videos?.[role]||{},allowed=C.viewerAllowed(role,state,bootstrap.authenticated,bootstrap.trial_authenticated),live=!!(connected&&allowed&&v.live);
  const blocked=role==='remote'&&C.activeTrialBlock(state);
  $(`${label}-viewer`).classList.toggle('live',live);
  put(`${label}-status`,live?'Receiving real video':blocked?'IP blocked':role==='remote'?(state.auth?.session_authorized?'Connecting video':'Awaiting credentials'):(bootstrap.authenticated?'Reconnecting':'Operator sign-in required'));
  put(`${label}-overlay`,blocked?'IP blocked · video denied':role==='remote'?(state.auth?.session_authorized?'Authenticated · waiting for video':'No video before correct ID / password'):(bootstrap.authenticated?'Waiting for normal camera frames':'Operator viewing authorization required'));
  $(`${label}-overlay`).hidden=live;$(`${label}-image`).hidden=!live;
  put(`${label}-frames`,`${num(v.decoded_frames).toLocaleString()} decoded frames`);
}
function renderAudit(state){
  const rows=(state.auth?.logs||[]).slice(0,12),body=$('auth-log');body.replaceChildren();
  for(const row of rows){
    const tr=document.createElement('tr');tr.append(node('td',clock(C.auditTime(row))),node('td',source(row.src,state)),node('td',C.auditResult(row),row.result==='auth_failure'?'failure':''),node('td',row.result==='access_blocked'?`Kernel drop Δ ${num(row.drop_packets_delta)}`:row.status?`RTSP ${row.status}`:'OpenWrt CONTROL'));body.append(tr);
  }
  if(!rows.length){const tr=document.createElement('tr'),td=node('td','No router authentication records yet.');td.colSpan=4;tr.append(td);body.append(tr);}
  const trialRows=(state.auth?.logs||[]).filter(r=>r.src===state.auth?.source_ip).slice(0,8).reverse();
  const lines=trialRows.map(r=>`[${clock(C.auditTime(r))}] [ROUTER] ${C.auditResult(r)}${r.result==='access_blocked'?` · drop Δ ${num(r.drop_packets_delta)}`:''}`);
  const latest=C.latestTrial(state);
  if(latest)lines.push(`[MODEL · OpenWrt C] score ${num(latest.score).toFixed(3)} / threshold ${num(latest.threshold).toFixed(2)} · ${latest.prediction==='suspicious'?'suspicious':latest.prediction||'completed episode'}`);
  const terminal=$('terminal-log'),atEnd=terminal.scrollTop+terminal.clientHeight>=terminal.scrollHeight-25;
  terminal.textContent=lines.length?lines.join('\n'):'$ waiting for an explicit access attempt\nNo saved attack log is being replayed.';
  if(atEnd)terminal.scrollTop=terminal.scrollHeight;
}
function renderModel(state){
  const model=state.auth?.rtsp_model||{},latest=C.latestTrial(state);
  put('model-label',model.enabled?'OpenWrt native C · authentication':'Authentication model unavailable');
  put('model-score',latest?`Score ${num(latest.score).toFixed(3)} · threshold ${num(latest.threshold).toFixed(2)} · ${latest.prediction||'completed'}`:'No completed trial episode yet');
  put('model-id',`Controlled lab model · ID ${(model.model_id||'pending').slice(0,16)} · ${num(model.scored)} completed episodes · ${num(model.pending_episodes)} pending. A small controlled holdout does not establish field accuracy.`);
  const verdicts=(state.verdicts||[]).slice(0,3),box=$('raw-traffic');box.replaceChildren();
  for(const v of verdicts){const models=(v.models||[]).map(x=>`${x.head}: ${x.label}`).join(' / ');box.append(node('p',`${source(v.src,state)} → ${source(v.dst,state)} · ${models||'Raw traffic verdict'}`));}
  if(!verdicts.length)box.textContent='No raw traffic verdict yet.';
}
function renderDecision(state){
  chosen=C.candidate(state);const blocked=C.activeTrialBlock(state),uncertain=!!state.firewall_error;
  $('approve-block').disabled=!connected||!bootstrap.authenticated||!chosen||blocked||actionBusy||uncertain||chosen.status==='unconfirmed';
  $('release-block').disabled=!connected||!bootstrap.authenticated||!chosen||!blocked||actionBusy;
  const panel=document.querySelector('.decision');panel.classList.toggle('alert',!!chosen||uncertain);
  if(uncertain){put('decision-title','Router state needs confirmation');put('decision-evidence','Refresh state before another action. An unconfirmed response is not treated as a successful block.');}
  else if(chosen){put('decision-title',blocked?'Trial IP blocked · normal viewer protected':`Authentication ML alert · score ${chosen.score.toFixed(3)}`);put('decision-evidence',`${source(chosen.src,state)} → Camera RTSP · ${clock(chosen.received_at)} KST · OpenWrt native C · ${blocked?'release, then reauthenticate to restore trial video':'review the actual router log before approving a block'}.`);}
  else{put('decision-title','Waiting for a fresh authentication-model alert');put('decision-evidence','Rules and raw traffic labels remain visible as separate evidence. Only a fresh, actionable authentication-model event enables this approval.');}
  put('feature-evidence',chosen?`failure_count=${num(chosen.features?.failure_count)} · failure_ratio=${num(chosen.features?.failure_ratio).toFixed(2)} · max_failure_streak=${num(chosen.features?.max_failure_streak)}`:'10-second idle boundary · 9 episode features · no automatic model block');
  if(!actionBusy)put('action-status',!bootstrap.authenticated?'Restore operator session to approve actions':blocked?'Block verified in router state':'Explicit operator approval required');
}
function render(state){
  current=state;const auth=state.auth||{},model=auth.rtsp_model||{};
  put('operator-status',bootstrap.authenticated?'Operator session':'View only');$('operator-status').classList.toggle('ready',!!bootstrap.authenticated);
  put('connection-status',auth.reader_status==='watching'?'OpenWrt audit feed connected':'Router audit feed reconnecting');
  put('success-count',num(auth.successes));put('failure-count',num(auth.failures));put('rule-count',num(auth.alerts));put('ml-count',num(model.alerts));put('block-count',state.firewall_error?'?':(state.blocks||[]).length);
  put('last-observed',`Observed ${clock(state.at)} KST · counts include retained router observations`);
  const terminalNames={awaiting_credentials:'AWAITING CREDENTIALS',authenticating:'AUTHENTICATING',authenticated:'AUTHENTICATED',authentication_failed:'AUTHENTICATION FAILED',blocked:'IP BLOCKED'};
  const cooldown=Math.max(0,Math.ceil((cooldownUntil-Date.now())/1000));
  put('terminal-state',cooldown?`LAB COOLDOWN ${cooldown}s`:terminalNames[auth.status]||'WAITING');
  $('login-once').disabled=$('login-six').disabled=!connected||!bootstrap.test_csrf||!auth.enabled||auth.busy||loginBusy||cooldown>0;
  $('reconnect-normal').disabled=!connected||!bootstrap.authenticated||!!state.recovery?.busy;
  $('export-log').hidden=!bootstrap.authenticated;
  $('end-trial').disabled=!connected||!bootstrap.authenticated||auth.busy||actionBusy;
  put('recovery-status',`Local service: responding. Operator: ${bootstrap.authenticated?'signed in':'view only'}. Normal video: ${state.videos?.admin?.live?'live':'not live'}. Router audit: ${auth.reader_status||'unknown'}. Normal recovery: ${state.recovery?.status||'idle'}.`);
  renderVideo('normal','admin',state);renderVideo('trial','remote',state);renderAudit(state);renderModel(state);renderDecision(state);
}
async function poll(force=false){
  if(pollBusy||(!force&&(!enabled||document.hidden)))return;pollBusy=true;
  try{if(force||Date.now()-lastBootstrap>15000)await session();const state=await request('/api/state');connected=true;lastSuccess=Date.now();render(state);}
  catch(error){connected=false;hideImages();put('connection-status','Local service unavailable · preserved evidence is not live');notice(error.message,true);for(const id of ['approve-block','release-block','login-once','login-six','reconnect-normal','end-trial'])$(id).disabled=true;}
  finally{pollBusy=false;}
}
async function login(repeat){
  if(loginBusy||Date.now()<cooldownUntil)return;if(!$('trial-login').reportValidity())return;
  const username=$('camera-id').value,password=$('camera-password').value;
  loginBusy=true;$('camera-password').value='';notice(`Sending ${repeat} real RTSP authentication request${repeat===1?'':'s'} from the trial VM.`);
  try{
    if(!bootstrap.test_csrf)await session();
    for(const count of C.batches(repeat)){
      await request('/api/test/login',{username,password,repeat:count},'trial');
      if(repeat===6)cooldownUntil=Date.now()+30000;
      const deadline=Date.now()+40000;
      while(Date.now()<deadline){const state=await request('/api/state');connected=true;lastSuccess=Date.now();render(state);if(!state.auth?.busy)break;await new Promise(resolve=>setTimeout(resolve,500));}
      if(current?.auth?.busy)throw new Error('Authentication job still active. Refresh before making another attempt.');
    }
    lastBootstrap=0;await poll(true);notice(repeat===6?'Six real attempts completed. Read the model evidence during the lab cooldown; then try the correct account before approving a block.':'Request completed. Follow the actual router audit and camera receiver.');
  }
  catch(error){notice(error.message,true);await poll(true);}finally{loginBusy=false;if(current)render(current);}
}
function review(action){
  if(!chosen||actionBusy)return;pendingAction={action,event:chosen};put('approval-heading',action==='block'?'Approve trial IP block':'Approve trial IP release');put('approval-target',`${source(chosen.src,current)} → Camera RTSP · native C score ${chosen.score.toFixed(3)} · threshold ${chosen.threshold.toFixed(2)}`);$('approval-reason').value=action==='block'?'Repeated failed authentication; model and router log reviewed.':'Trial viewer reviewed; release and require reauthentication.';put('approval-submit',action==='block'?'Approve block':'Approve release');$('approval-dialog').showModal();
}
$('trial-login').addEventListener('submit',e=>{e.preventDefault();login(1);});$('login-six').addEventListener('click',()=>login(6));
$('approve-block').addEventListener('click',()=>review('block'));$('release-block').addEventListener('click',()=>review('unblock'));
$('approval-cancel').addEventListener('click',()=>{$('approval-dialog').close();pendingAction=null;});
$('approval-form').addEventListener('submit',async e=>{
  e.preventDefault();if(!pendingAction||actionBusy)return;const review=pendingAction;actionBusy=true;$('approval-submit').disabled=true;put('action-status','Waiting for actual kernel readback; the action is not retried.');if(current)renderDecision(current);
  try{await request('/api/action',{event_id:review.event.id,action:review.action,ttl:Number($('block-ttl').value),reason:$('approval-reason').value.trim()});$('approval-dialog').close();notice(review.action==='block'?'Router block verified. Confirm normal frames continue and the trial receiver stops.':'Router release verified. Correct credentials are required again for trial video.');}
  catch(error){notice(error.message,true);$('approval-dialog').close();}
  finally{actionBusy=false;pendingAction=null;$('approval-submit').disabled=false;await poll(true);}
});
$('refresh').addEventListener('click',async()=>{await poll(true);if(connected)notice('Display refreshed. Logs, alerts and firewall state are preserved.');});
$('show-addresses').addEventListener('change',()=>{if(current)render(current);});
$('reconnect-normal').addEventListener('click',async()=>{try{await request('/api/recovery/normal',{});notice('Normal decoder recovery started. Audit history and firewall policy are preserved.');await poll(true);}catch(error){notice(error.message,true);}});
$('open-recovery').addEventListener('click',()=>{$('recovery-code').value='';$('recovery-dialog').showModal();});
$('recovery-close').addEventListener('click',()=>{$('recovery-dialog').close();$('recovery-code').value='';});$('recovery-refresh').addEventListener('click',()=>poll(true));
$('end-trial').addEventListener('click',async()=>{if(actionBusy)return;actionBusy=true;$('end-trial').disabled=true;try{await request('/api/operator/end-trial',{});notice('Trial session ended. Logs and blocks are preserved; correct credentials are required again.');}catch(error){notice(error.message,true);}finally{actionBusy=false;await poll(true);}});
$('operator-recovery').addEventListener('submit',async e=>{e.preventDefault();$('recover-operator').disabled=true;try{await request('/api/operator/recover',{code:$('recovery-code').value.trim()},'trial');$('recovery-code').value='';await poll(true);if(bootstrap.authenticated){$('recovery-dialog').close();notice('Operator viewing and approval session restored.');}}catch(error){notice(error.message,true);$('recovery-code').value='';}finally{$('recover-operator').disabled=false;}});
window.addEventListener('message',e=>{if(!embedded||e.origin!==location.origin||e.source!==window.parent||e.data?.type!=='medsec-visibility')return;enabled=e.data.active===true;if(enabled)poll(true);});
document.addEventListener('visibilitychange',()=>{if(!document.hidden)poll(true);});
setInterval(()=>{if(!enabled||document.hidden||!current||!connected)return;if(Date.now()-lastSuccess>15000){hideImages();return;}for(const [label,role] of [['normal','admin'],['trial','remote']]){if(C.viewerAllowed(role,current,bootstrap.authenticated,bootstrap.trial_authenticated)&&current.videos?.[role]?.live)$(`${label}-image`).src=`/api/video/${role}.jpg?t=${Date.now()}`;}},800);
setInterval(()=>poll(),1800);poll(true);
})();
