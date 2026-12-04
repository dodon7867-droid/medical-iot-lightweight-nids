'use strict';
const $=id=>document.getElementById(id);
let csrf=null,authenticated=false,current=null,review=null,busy=false,connected=false;
const labels={'Service flood':'서비스 부하 신호','Login guess':'로그인 추측 신호','Reconnaissance':'정찰 신호','Lateral movement':'내부 이동 신호','Exfiltration':'외부 전송 신호','Connection burst':'반복 연결 신호','Demo review event':'모의 검토 경고','Benign':'정상 분류'};
const statusNames={pending:'검토 대기',blocked:'차단 적용',released:'해제 완료',deferred:'보류',expired:'만료·해제',unconfirmed:'적용 확인 필요'};
const actionNames={block:'차단',unblock:'해제',defer:'보류',expire:'만료 확인',reconcile:'상태 재확인'};
function text(tag,value,className){const node=document.createElement(tag);node.textContent=value;if(className)node.className=className;return node;}
function timeLabel(value){return value?new Date(value*1000).toLocaleTimeString('ko-KR',{hour12:false}):'대기';}
function toast(message){$('toast').textContent=message;$('toast').style.display='block';setTimeout(()=>$('toast').style.display='none',4500);}
async function request(path,body){const response=await fetch(path,body?{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf||''},body:JSON.stringify(body)}:{cache:'no-store'});const data=await response.json();if(!response.ok){if(response.status===403&&body){csrf=null;authenticated=false;if(current)render(current);}throw new Error(data.error||'요청 실패');}return data;}
function showReview(event,action){review={event,action};$('review-title').textContent=`${actionNames[action]} 검토`;$('review-target').textContent=`${event.src} → ${event.dst} · TCP ${event.dport}`;$('review-context').textContent=event.demo?'명시적인 모의 경고입니다. 실제 연결에 대한 조치가 적용됩니다.':`${labels[event.behavior]||event.behavior} · ${timeLabel(event.received_at)}`;$('reason').value=event.demo?'카메라 선택적 대응 연동 시험':'';$('ttl-label').hidden=action!=='block';$('confirm').textContent=action==='defer'?'보류 기록':`승인 후 ${actionNames[action]}`;$('review').showModal();}
function modelSummary(event){
  const models=Array.isArray(event.models)?event.models:[];
  return models.map(m=>`${m.head}: ${labels[m.label]||m.label}`).join(' / ')||'모델 판정 자료 없음';
}
function evidence(event){
  if(event.demo)return 'AI 탐지 성과에 포함하지 않는 명시적인 모의 경고';
  if(event.origin==='connection_rule')return `판정 도착 60초 창 · ${event.connection_count}개 연결 Flow · 인증 실패 여부 미확인`;
  return '모델 분류 · 관리자 검토 필요';
}
function staleEvidence(event){return !!current && current.at-event.received_at>900;}
function drawAlerts(events){
  const container=$('alerts');container.replaceChildren();
  $('pending').textContent=`${events.filter(e=>e.status==='pending'&&!staleEvidence(e)).length} pending`;
  if(!events.length){
    const empty=text('div','현재 검토할 경고가 없습니다.','empty');
    empty.append(text('small','실제 탐지 또는 명시적인 모의 경고가 이곳에 표시됩니다.'));container.append(empty);return;
  }
  for(const event of events.slice(0,20)){
    const stale=staleEvidence(event),card=text('article','','alert-card'),top=text('div','','alert-top');
    const active=['blocked','unconfirmed'].includes(event.status);
    const status=(statusNames[event.status]||event.status)+(stale&&!active?' · 근거 기한 경과':'');
    top.append(text('h3',labels[event.behavior]||event.behavior),text('span',event.demo?'모의 · '+status:status,`tag ${event.demo?'warn':''}`));
    card.append(top,text('p',`${event.src} → ${event.dst}:${event.dport}`),text('small',`${timeLabel(event.received_at)} · ${evidence(event)}`,'alert-time'));
    if(!event.demo){
      card.append(text('p',modelSummary(event),'alert-time'));
      const delay=(event.decision_time_us-event.flow_time_us)/1e6;
      if(Number.isFinite(delay)&&delay>=0)card.append(text('small',`Flow 시작 → 판정 ${delay.toFixed(1)}초`,'alert-time'));
    }
    const actions=text('div','','alert-actions');
    for(const action of active?['unblock']:['block','defer']){
      const button=text('button',actionNames[action],action==='block'?'danger':'secondary');
      button.disabled=!authenticated||(action!=='unblock'&&stale)||(action!=='defer'&&!event.actionable);
      button.addEventListener('click',()=>showReview(event,action));actions.append(button);
    }
    if(stale&&!active)actions.append(text('span','15분 지난 근거입니다. 최신 이벤트를 확인하세요.','alert-time'));
    else if(!event.actionable)actions.append(text('span','보호 정책상 차단 불가','alert-time'));
    card.append(actions);container.append(card);
  }
}
function render(state){current=state;$('flow-count').textContent=state.flows.toLocaleString();$('flag-count').textContent=state.raw_flags.toLocaleString();$('alert-count').textContent=state.alerts.toLocaleString();$('block-count').textContent=state.firewall_error?'확인 필요':state.blocks.length;$('worker').textContent=state.worker_status==='capturing'?'실시간 수집 · 카메라 양방향 Flow':state.worker_status==='not_started'?'분석 입력 대기':`수집 상태: ${state.worker_status}`;$('mode').textContent=state.demo_enabled?'시연 환경 · 모의 경고 사용 가능':'실험 환경 · 자동 차단 없음';$('mode').className='tag '+(state.demo_enabled?'warn':'');$('operator').textContent=authenticated?'운영자 세션':'보기 전용';$('operator').className='tag '+(authenticated?'live':'muted');$('demo').hidden=!state.demo_enabled;$('demo').disabled=!authenticated;const notice=state.firewall_error||(!authenticated?'현재 보기 전용입니다. 로컬 운영자 링크로 접속해야 대응을 승인할 수 있습니다.':'');$('notice').hidden=!notice;$('notice').textContent=notice;for(const role of ['admin','remote']){const video=state.videos[role];const card=$(`video-${role}`);const live=video?.live;card.classList.toggle('live',!!live);card.classList.toggle('stale',!live);const tag=card.querySelector('.video-status');tag.textContent=live?'실제 영상 수신':video?.decoded_frames?'수신 지연·재연결':'영상 연결 중';tag.className='tag video-status '+(live?'live':'warn');card.querySelector('.video-overlay').textContent=video?.decoded_frames?'영상 수신이 멈췄습니다 · 마지막 화면':'영상 연결 중';card.querySelector('.frame-count').textContent=`${(video?.decoded_frames||0).toLocaleString()} decoded frames`;}$('model-name').textContent=(state.model.upstream_commit?'팀 확정 모델(K=100)':'비교 실험 모델')+` · ${state.model.n_features}개 입력 피처 · Flood / Guess / Stage`;drawAlerts(state.events);$('audit').replaceChildren();if(!state.audit.length)$('audit').append(text('p','아직 수행한 조치가 없습니다.','empty compact'));for(const row of state.audit.slice(0,12)){const node=text('div','','audit-row');node.append(text('span',timeLabel(row.at)),text('strong',`${actionNames[row.action]||row.action} · ${row.result==='success'?'성공':'실패'}`),text('span',row.reason));$('audit').append(node);}$('flows').replaceChildren();for(const flow of state.verdicts.slice(0,14)){const tr=document.createElement('tr');const values=[timeLabel(flow.decision_time_us/1e6),flow.src,`${flow.dst}:${flow.dport}`,labels[flow.behavior]||flow.behavior,modelSummary(flow)];for(const value of values)tr.append(text('td',value));$('flows').append(tr);}}
function connectionLost(){
  connected=false;
  $('worker').textContent='관제 서버 연결 중단';$('mode').textContent='연결 확인 필요';$('mode').className='tag warn';
  $('block-count').textContent='확인 필요';$('demo').disabled=true;
  $('notice').hidden=false;$('notice').textContent='관제 상태를 확인할 수 없습니다. 마지막 확인 화면이며 대응 승인이 중지됩니다.';
  for(const button of $('alerts').querySelectorAll('button'))button.disabled=true;
  for(const role of ['admin','remote']){
    const card=$(`video-${role}`);card.classList.remove('live');card.classList.add('stale');
    const tag=card.querySelector('.video-status');tag.textContent='상태 확인 불가';tag.className='tag video-status warn';
    card.querySelector('.video-overlay').textContent='관제 연결 중단 · 마지막 확인 화면';
  }
}
async function poll(){if(busy)return;busy=true;try{const recovering=!connected;const state=await request('/api/state');if(recovering){const session=await request('/api/bootstrap');csrf=session.csrf;authenticated=session.authenticated;}connected=true;render(state);}catch(error){connectionLost();}finally{busy=false;}}
$('demo').addEventListener('click',async()=>{try{await request('/api/demo-event',{});await poll();}catch(error){toast(error.message);}});
for(const id of ['cancel','cancel-bottom'])$(id).addEventListener('click',()=>$('review').close());
$('review-form').addEventListener('submit',async event=>{event.preventDefault();if(!review)return;const button=$('confirm');button.disabled=true;try{await request('/api/action',{event_id:review.event.id,action:review.action,reason:$('reason').value,ttl:Number($('ttl').value)});$('review').close();toast('공유기 적용 결과를 확인하고 기록했습니다.');await poll();}catch(error){toast(error.message);}finally{button.disabled=false;}});
setInterval(()=>{$('clock').textContent=new Date().toLocaleString('ko-KR',{hour12:false});},1000);
setInterval(()=>{if(!connected)return;for(const role of ['admin','remote']){$(`image-${role}`).src=`/api/video/${role}.jpg?t=${Date.now()}`;}},700);
poll();setInterval(poll,1200);
