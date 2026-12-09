'use strict';
const videoStates={connecting:'연결 중',reconnecting:'카메라·VM 연결 재시도 중',credentials_unavailable:'저장된 정상 계정을 읽을 수 없음',dependency_unavailable:'영상 수신 환경 점검 필요',stopped:'수신 중지',live:'영상 수신 중'};
function diagnosticRow(name,message,ok){const row=text('div','','diagnostic-row');row.append(text('strong',name),text('span',message,ok?'diagnostic-ok':'diagnostic-warn'));return row;}
function renderRecovery(state){
  const recovery=state.recovery||{},normal=state.videos.admin||{};
  $('last-refresh').textContent=`마지막 수신 ${timeLabel(state.at)}`;
  $('operator-recover').textContent=authenticated?'운영자 세션 재발급':'운영자 세션 복구';
  $('operator-recover').disabled=!connected;
  $('normal-reconnect').disabled=!connected||!authenticated||!!recovery.busy;
  $('normal-account').disabled=!connected||!authenticated||!!recovery.busy;
  $('normal-submit').disabled=!connected||!authenticated||!!recovery.busy;
  $('recovery-message').textContent=recovery.message||'정상 영상에 문제가 있으면 다시 연결하세요.';
  $('normal-hint').textContent=!authenticated?'운영자 세션 복구 후 영상을 확인하세요.':normal.live?'정상 영상 수신 중':recovery.busy?recovery.message:(videoStates[normal.status]||'수신 상태 확인 필요');
  const box=$('diagnostics');box.replaceChildren();
  box.append(diagnosticRow('관제 서버','응답 정상',true),diagnosticRow('운영자 세션',authenticated?'연결됨':'보기 전용 · 복구 코드로 세션 복구',authenticated),
    diagnosticRow('정상 영상',normal.live?'실제 프레임 수신 중':videoStates[normal.status]||'수신 지연',!!normal.live),
    diagnosticRow('인증 로그',state.auth?.reader_status==='watching'?'OpenWrt 원본 수집 중':'OpenWrt 연결 확인 필요',state.auth?.reader_status==='watching'),
    diagnosticRow('Flow 분석',state.worker_status==='capturing'?'수집 중':'분석기 연결 확인 필요',state.worker_status==='capturing'),
    diagnosticRow('IP 차단 조회',state.firewall_error||'응답 정상',!state.firewall_error));
}
function recoveryDisconnected(){
  $('last-refresh').textContent='연결 중단 · 상태 새로고침으로 재시도';
  for(const id of ['normal-reconnect','normal-account','normal-submit','operator-recover'])$(id).disabled=true;
  $('diagnostics').replaceChildren(diagnosticRow('관제 서버','응답 없음 · 이 PC의 「관제 서버 시작.cmd」 실행 후 새로고침',false));
  $('recovery-message').textContent='화면이 열리지 않으면 관제 서버가 실행 중인지 먼저 확인하세요.';
}
async function reconnectNormal(body={}){
  $('normal-reconnect').disabled=true;$('normal-submit').disabled=true;
  try{await request('/api/recovery/normal',body);$('normal-password').value='';$('normal-dialog').close();$('recovery-panel').open=true;toast('정상 영상 복구를 시작했습니다.');await poll(true);}
  catch(error){toast(error.message);await poll(true);}
}
$('refresh-state').addEventListener('click',async()=>{sessionChecked=0;await poll(true);if(connected){refreshImages();toast('현재 상태를 다시 불러왔습니다. 로그·경보·차단은 유지됩니다.');}});
$('recovery-help').addEventListener('click',()=>{$('recovery-panel').open=true;$('recovery-panel').scrollIntoView({behavior:'smooth',block:'nearest'});});
$('normal-reconnect').addEventListener('click',()=>reconnectNormal());
$('normal-account').addEventListener('click',()=>{$('normal-password').value='';$('normal-dialog').showModal();});
$('normal-form').addEventListener('submit',event=>{event.preventDefault();reconnectNormal({username:$('normal-username').value,password:$('normal-password').value});});
$('operator-recover').addEventListener('click',()=>{$('recovery-code').value='';$('operator-dialog').showModal();});
$('operator-form').addEventListener('submit',async event=>{
  event.preventDefault();$('operator-submit').disabled=true;
  try{await request('/api/operator/recover',{code:$('recovery-code').value.trim()},true);$('recovery-code').value='';$('operator-dialog').close();sessionChecked=0;await poll(true);refreshImages();toast('운영자 세션을 복구했습니다.');}
  catch(error){toast(error.message);$('recovery-code').value='';}
  finally{$('operator-submit').disabled=false;}
});
for(const [id,dialog] of [['normal-cancel','normal-dialog'],['operator-cancel','operator-dialog']])$(id).addEventListener('click',()=>{$(dialog).close();$('normal-password').value='';$('recovery-code').value='';});
if(new URLSearchParams(location.search).get('recover')==='1')$('operator-dialog').showModal();
