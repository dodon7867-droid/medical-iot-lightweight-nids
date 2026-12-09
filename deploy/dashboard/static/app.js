'use strict';
const $=id=>document.getElementById(id);
let csrf=null,testToken=null,authenticated=false,trialAuthenticated=false,current=null,review=null,busy=false,connected=false,sessionChecked=0;
const resultNames={challenge:'인증 challenge · 실패 아님',challenge_refresh:'nonce 갱신 · 실패 아님',auth_success:'인증 성공',auth_failure:'인증 실패',unauthorized_request:'미인증 접근 거부',authentication_not_required:'카메라 인증 설정 확인 필요',protocol_response:'RTSP 응답',ip_block:'IP 차단 적용',ip_unblock:'IP 차단 해제',access_blocked:'IP 차단으로 연결 거부'};
const statusNames={pending:'검토 대기',blocked:'차단 적용',released:'해제 완료',deferred:'보류',expired:'만료·해제',unconfirmed:'적용 확인 필요'};
const trialNames={awaiting_credentials:'AWAITING CREDENTIALS',authenticating:'AUTHENTICATING',authenticated:'AUTHENTICATED',authentication_failed:'AUTHENTICATION FAILED',blocked:'IP BLOCKED'};
function text(tag,value,className){const n=document.createElement(tag);n.textContent=value;if(className)n.className=className;return n;}
function timeLabel(value){return value?new Date(value*1000).toLocaleTimeString('ko-KR',{hour12:false}):'—';}
function toast(message){$('toast').textContent=message;$('toast').style.display='block';setTimeout(()=>$('toast').style.display='none',4500);}
let pollController=null;
async function request(path,body,trial=false,signal=null){
  const controller=new AbortController(),abort=()=>controller.abort();
  if(signal?.aborted)controller.abort();else signal?.addEventListener('abort',abort,{once:true});
  const timeout=setTimeout(abort,8000);
  try{
    const response=await fetch(path,{signal:controller.signal,cache:'no-store',...(body?{method:'POST',headers:{'Content-Type':'application/json',...(trial?{'X-Test-Token':testToken||''}:{'X-CSRF-Token':csrf||''})},body:JSON.stringify(body)}:{})});
    const data=await response.json();
    if(signal?.aborted)throw new Error("새 상태 조회로 전환했습니다.");if(!response.ok){if(response.status===403){sessionChecked=0;if(!trial)authenticated=false;}throw new Error(data.error||'요청 실패');}
    return data;
  }catch(error){if(error.name==='AbortError')throw new Error('응답이 지연되고 있습니다. 상태 새로고침으로 다시 확인하세요.');throw error;}
  finally{clearTimeout(timeout);signal?.removeEventListener('abort',abort);}
}
async function session(signal){const d=await request('/api/bootstrap',null,false,signal);csrf=d.csrf;testToken=d.test_csrf;authenticated=d.authenticated;trialAuthenticated=d.trial_authenticated;sessionChecked=Date.now();}
function showReview(event,action){
  review={event,action};$('review-title').textContent=action==='block'?'시험 사용자 IP 차단':'시험 사용자 IP 차단 해제';
  $('review-target').textContent=`${event.src} → ${event.dst}:${event.dport}`;
  $('review-context').textContent=evidenceLabel(event)+' · '+evidenceText(event);
  $('reason').value=action==='block'?'모델 판정·로그와 접근 맥락을 검토한 후 조치':'검토 후 시험 사용자 접근 복구';
  $('ttl-label').hidden=action!=='block';$('confirm').textContent=action==='block'?'승인 후 차단':'승인 후 해제';$('review').showModal();
}
function drawAlerts(state){if(typeof renderSourceAlerts==='function')renderSourceAlerts(state);}
function renderVideo(role,state){const video=state.videos[role],auth=state.auth||{},card=$(`video-${role}`);const allowed=role==='admin'?authenticated:(auth.session_authorized&&(authenticated||trialAuthenticated));const live=!!(video?.live&&allowed);card.classList.toggle('live',live);const tag=card.querySelector('.video-status');let label=live?'실제 영상 수신':role==='remote'?(auth.status==='blocked'?'IP 차단됨':auth.session_authorized?'영상 연결 중':'인증 대기'):(authenticated?'영상 연결 중':'운영자 열람 인증 필요');tag.textContent=label;tag.className='video-status pill '+(live?'live':'warn');card.querySelector('.video-overlay').textContent=role==='remote'?(auth.status==='blocked'?'IP 차단 · 영상 접근 불가':auth.session_authorized?'인증 완료 · 영상 연결 중':'인증 전 · 영상 접근 불가'):(authenticated?'정상 영상 연결 중 · 연결·복구에서 확인하세요.':'정상 계정 영상 · 운영자 열람 인증 필요');card.querySelector('.frame-count').textContent=`${(video?.decoded_frames||0).toLocaleString()} decoded frames`;}
function render(state){if(typeof renderRecovery==='function')renderRecovery(state);current=state;const a=state.auth||{};$("export-logs").hidden=!authenticated;$('operator').textContent=authenticated?'운영자 세션':'보기 전용';$('operator').className='pill '+(authenticated?'live':'warn');$('worker').textContent=state.worker_status==='capturing'?'OpenWrt 수집 중':`수집: ${state.worker_status}`;$('success-count').textContent=(a.successes||0).toLocaleString();$('failure-count').textContent=(a.failures||0).toLocaleString();$('auth-alert-count').textContent=(a.alerts||0).toLocaleString();$('block-count').textContent=state.firewall_error?'확인 필요':state.blocks.length;$('log-status').textContent=a.reader_status==='watching'?'OpenWrt 원본 수신':`로그: ${a.reader_status||'미활성'}`;$('log-status').className='pill '+(a.reader_status==='watching'?'live':'warn');$('model-status').textContent=a.model?.ready?`OneClassSVM · 정상 기준 ${a.model.baseline_rows}행`:'ML 정상 기준 학습 중';$('trial-status').textContent=trialNames[a.status]||'INITIALIZING';$('ml-score').textContent=a.latest_score?`ML ${a.latest_score.decision_score.toFixed(4)}`:'ML —';$('login').disabled=!a.enabled||!!a.busy;$('repeat').disabled=!a.enabled||!!a.busy;const notice=state.firewall_error||a.model_error||(!authenticated?'영상 관제와 차단 조치는 운영자 세션이 필요합니다. 시험 계정의 인증 시도는 별도로 진행할 수 있습니다.':'');$('notice').hidden=!notice;$('notice').textContent=notice;for(const r of ['admin','remote'])renderVideo(r,state);drawAlerts(state);$('auth-logs').replaceChildren();for(const row of (a.logs||[]).slice(0,100)){const tr=document.createElement('tr');const result=resultNames[row.result]||row.result;const values=[timeLabel(row.ts_us/1e6),row.src,row.username||'—',row.status||'—',result,row.ml_score===undefined?'—':row.ml_score.toFixed(4)];for(const v of values)tr.append(text('td',String(v)));tr.className=['auth_failure','unauthorized_request','access_blocked'].includes(row.result)?'result-error':row.result==='auth_success'?'result-success':'result-muted';$('auth-logs').append(tr);}if(!(a.logs||[]).length){const tr=document.createElement('tr');const td=text('td','공유기 인증 로그를 기다리고 있습니다.');td.colSpan=6;tr.append(td);$('auth-logs').append(tr);}
const terminal=$('terminal'),nearBottom=terminal.scrollHeight-terminal.scrollTop-terminal.clientHeight<45;terminal.replaceChildren();if(!(a.terminal||[]).length)terminal.append(text('div','$ 대기 중\nID/PW를 입력한 후 접근을 시도하세요.','terminal-placeholder'));for(const row of a.terminal||[]){const line=text('div','','terminal-line '+row.kind);line.append(text('span',timeLabel(row.at),'terminal-time'),text('span',row.message));terminal.append(line);}if(nearBottom)terminal.scrollTop=terminal.scrollHeight;$('flow-summary').textContent=`Flow ${state.flows} · Flow 모델 원시 신호 ${state.raw_flags} · 인증 전용 ML과 별도`;$('model-name').textContent=state.model.upstream_commit?'Flow 모델: 팀 확정 K=100 · 7개 피처':'Flow 모델: 비교 실험';if(typeof renderModelEvidence==='function')renderModelEvidence(state);$('audit').replaceChildren();for(const row of state.audit.slice(0,8)){$('audit').append(text('div',`${timeLabel(row.at)} · ${row.action} · ${row.result} · ${row.reason}`,'audit-row'));}}
function disconnected(){connected=false;if(typeof recoveryDisconnected==='function')recoveryDisconnected();$('worker').textContent='관제 서버 연결 중단';$('notice').hidden=false;$('notice').textContent='서버 상태를 확인할 수 없습니다. 영상은 마지막 확인 상태이며 조작이 중지됩니다.';$('login').disabled=true;$('repeat').disabled=true;$('block-count').textContent='확인 필요';for(const r of ['admin','remote']){const card=$(`video-${r}`);card.classList.remove('live');card.querySelector('.video-status').textContent='상태 확인 불가';card.querySelector('.video-overlay').textContent='관제 연결 중단';}for(const b of $('alerts').querySelectorAll('button'))b.disabled=true;}
function refreshImages(){if(!connected||!current)return;for(const role of ['admin','remote']){const allowed=role==='admin'?authenticated:(current.auth?.session_authorized&&(authenticated||trialAuthenticated));if(allowed&&current.videos[role]?.live)$(`image-${role}`).src=`/api/video/${role}.jpg?t=${Date.now()}`;}}
async function poll(force=false){
  if(busy&&!force)return;
  if(force)pollController?.abort();
  const controller=new AbortController();pollController=controller;busy=true;
  try{
    if(!sessionChecked||Date.now()-sessionChecked>5000)await session(controller.signal);
    const state=await request('/api/state',null,false,controller.signal);
    if(pollController!==controller)return;
    connected=true;render(state);
  }catch(error){if(pollController===controller)disconnected();}
  finally{if(pollController===controller)busy=false;}
}
async function login(repeat){const username=$('username').value,password=$('password').value;if(!username||!password){toast('ID와 비밀번호를 입력하세요.');return;}$('login').disabled=true;$('repeat').disabled=true;try{await request('/api/test/login',{username,password,repeat},true);$('password').value='';sessionChecked=0;await poll(true);}catch(e){toast(e.message);await poll();}}
$('login-form').addEventListener('submit',e=>{e.preventDefault();login(1);});$('repeat').addEventListener('click',()=>login(3));for(const id of ['cancel','cancel-bottom'])$(id).addEventListener('click',()=>$('review').close());$('review-form').addEventListener('submit',async e=>{e.preventDefault();if(!review)return;$('confirm').disabled=true;try{await request('/api/action',{event_id:review.event.id,action:review.action,reason:$('reason').value,ttl:Number($('ttl').value)});$('review').close();toast('OpenWrt 적용 결과를 확인했습니다.');await poll();}catch(error){toast(error.message);}finally{$('confirm').disabled=false;}});setInterval(()=>{$('clock').textContent=new Date().toLocaleTimeString('ko-KR',{hour12:false});},1000);setInterval(()=>{if(!connected||!current)return;for(const role of ['admin','remote']){const allowed=role==='admin'?authenticated:(current.auth?.session_authorized&&(authenticated||trialAuthenticated));if(allowed&&current.videos[role]?.live)$(`image-${role}`).src=`/api/video/${role}.jpg?t=${Date.now()}`;}},700);poll();setInterval(poll,1000);
