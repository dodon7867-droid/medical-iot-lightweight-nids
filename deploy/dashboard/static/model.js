'use strict';
function evidenceLabel(e){return e.origin==='model'?'학습된 트래픽 모델':e.origin==='auth_rule'?'인증 실패 횟수 규칙':e.origin==='connection_rule'?'연결 횟수 규칙':e.origin==='auth_ml'?'이전 시연 경고 · 모델 검증 미완료':e.origin==='demo'?'모의 이벤트':'출처 확인 필요';}
function evidenceText(e){
  if(e.origin==='auth_rule'||e.origin==='auth_ml')return `실제 인증 실패 ${e.failure_count}회 / ${e.failure_window_s||60}초 · 횟수 기반 운영 경고`;
  if(e.origin==='connection_rule')return `SYN을 포함한 연결 ${e.connection_count}회 · 트래픽 모델 판정과 별도`;
  return (e.models||[]).map(m=>`${m.head}: ${m.label}`).join(' / ')||e.behavior;
}
function renderSourceAlerts(state){
  const box=$('alerts');box.replaceChildren();
  if(!state.events.length){box.append(text('div','현재 검토 대기 경보가 없습니다. 모델의 정상 판정도 아래 표에서 확인할 수 있습니다.','empty'));return;}
  for(const e of state.events.slice(0,10)){
    const card=text('article','','alert-card'),top=text('div','','alert-top');
    top.append(text('h3',evidenceLabel(e)),text('span',statusNames[e.status]||e.status,'pill '+(['blocked','unconfirmed'].includes(e.status)?'error':'warn')));
    card.append(top,text('p',`${e.src} → ${e.dst}:${e.dport} · ${timeLabel(e.received_at)}`),text('p',evidenceText(e)));
    if(e.origin==='model')card.append(text('p','공격을 확정한 결과가 아닙니다. 인증 로그·장비 맥락을 확인한 뒤 조치하세요.'));
    const actions=text('div','','alert-actions'),active=['blocked','unconfirmed'].includes(e.status);
    const button=text('button',active?'차단 해제':'이 IP 차단',active?'secondary':'danger');
    button.disabled=!authenticated||!e.actionable||(!active&&state.at-e.received_at>900);
    button.addEventListener('click',()=>showReview(e,active?'unblock':'block'));actions.append(button);
    if(!e.actionable)actions.append(text('small','조치 범위 밖 · 정상 사용자 IP는 차단 보호'));
    else if(!authenticated)actions.append(text('small','운영자 세션 필요'));
    card.append(actions);box.append(card);
  }
}
function renderModelEvidence(state){
  const source=state.alert_sources||{},model=state.model||{};
  $('traffic-alert-count').textContent=(source.model||0).toLocaleString();
  $('model-status').textContent='인증 경고: 횟수 규칙 · 보조 모델은 성능 미검증';
  $('ml-score').textContent=state.auth?.latest_score?`참고 SVM ${state.auth.latest_score.decision_score.toFixed(4)}`:'참고 SVM —';
  $('ml-identity').textContent=(model.upstream_commit?'팀 main K=100':'비교 실험 모델')+` · ${model.n_features}개 피처 · ID ${(model.bundle_sha256||'').slice(0,12)}`;
  $('ml-scope').textContent=state.model_assessment?.scope||'트래픽 분류 모델 · 실제 RTSP 공격 정확도 검증 미완료';
  $('ml-features').textContent=(model.features||[]).join(' · ');
  $('camera-address').textContent=state.camera||state.capture?.peer||'주소 확인 중';
  const body=$('ml-verdicts');body.replaceChildren();
  for(const v of state.verdicts.slice(0,20)){
    const row=document.createElement('tr'),heads=new Map((v.models||[]).map(m=>[m.head,m]));
    const values=[timeLabel(v.received_at),`${v.src} → ${v.dst}:${v.dport}`,...['flood','guess','stage'].map(h=>heads.get(h)?.label||'—'),v.raw_flag?'위험 예측 · 검토 필요':'Benign'];
    for(const value of values)row.append(text('td',String(value)));
    row.className=v.raw_flag?'result-error':'result-success';body.append(row);
  }
  if(!state.verdicts.length){const row=document.createElement('tr'),cell=text('td','Flow 확정 대기 중 · 활성 영상 연결은 120초 분할 뒤 모델 결과가 갱신될 수 있습니다.');cell.colSpan=6;row.append(cell);body.append(row);}
  $('flow-summary').textContent=`분석 Flow ${state.flows} · 모델 원시 위험 예측 ${state.raw_flags} · 모델 경보 ${source.model||0} · 연결 규칙 경고 ${source.connection_rule||0}`;
}
