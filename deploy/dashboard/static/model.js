'use strict';
function evidenceLabel(e){return e.origin==='auth_model'?'RTSP 인증 전용 ML 모델':e.origin==='model'?(e.dport===554?'Flow 모델 원시 출력 · RTSP 공격 종류 미검증':'학습된 트래픽 모델'):e.origin==='auth_rule'?'인증 실패 횟수 규칙':e.origin==='connection_rule'?'연결 횟수 규칙':e.origin==='auth_ml'?'이전 시연 경고 · 모델 검증 미완료':e.origin==='demo'?'모의 이벤트':'출처 확인 필요';}
function evidenceText(e){
  if(e.origin==='auth_model')return `비밀번호 추측 패턴 · 모델 점수 ${e.score.toFixed(3)} / 기준 ${e.threshold.toFixed(2)} · ${e.runtime} · 통제 실험 검증 한정`;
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
    if(e.origin==='model')card.append(text('p','RTSP 비밀번호 대입을 Lateral movement로 확정할 수 없습니다. 아래 클래스는 학습 데이터의 원시 분류이며, 실제 인증 전용 모델과 별도로 확인하세요.'));
    if(e.origin==='auth_model')card.append(text('p',Object.entries(e.features||{}).map(([k,v])=>`${k}=${Number(v).toFixed(2)}`).join(' · ')));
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
  $('traffic-alert-count').textContent=(source.auth_model||0).toLocaleString();
  const specialist=state.auth?.rtsp_model||{};
  $('model-status').textContent=specialist.enabled?'인증 ML + 별도 횟수 규칙 · 운영자 승인':'인증 ML 미활성 · 횟수 규칙 경고';
  if($('rtsp-model-info'))$('rtsp-model-info').textContent=specialist.enabled?`통제 실험 검증 · ${specialist.model_id} · 특징 집계 WSL / 추론 ${specialist.runtime} · 완료 구간 ${specialist.scored} · 진행 구간 ${specialist.pending_episodes}`:`미활성 · ${specialist.error||'후보 모델 검증 기준 미충족'} · 미검증 모델로 경보를 만들지 않습니다.`;
  const latest=specialist.latest?.[0],names={guessing_pattern:'비밀번호 추측 패턴',typical:'일반 인증 패턴',uncertain:'불확실 · 판단 보류'};
  if($('rtsp-model-latest'))$('rtsp-model-latest').textContent=latest?`${latest.src} · ${names[latest.prediction]||latest.prediction} · 점수 ${latest.score.toFixed(3)} · ${Object.entries(latest.features).map(([k,v])=>`${k}=${Number(v).toFixed(2)}`).join(' · ')}`:'완료된 인증 구간 판정 대기';
  $('ml-score').textContent=latest?`인증 ML ${latest.score.toFixed(3)} · ${names[latest.prediction]}`:'인증 ML · 구간 완료 대기';
  if(specialist.error&&specialist.enabled)$('rtsp-model-info').textContent+=` · 오류: ${specialist.error}`;
  $('ml-identity').textContent=(model.upstream_commit?'팀 main K=100':'비교 실험 모델')+` · ${model.n_features}개 피처 · ID ${(model.bundle_sha256||'').slice(0,12)}`;
  $('ml-scope').textContent=state.model_assessment?.scope||'트래픽 분류 모델 · 실제 RTSP 공격 정확도 검증 미완료';
  $('ml-features').textContent=(model.features||[]).join(' · ');
  $('camera-address').textContent=state.camera||state.capture?.peer||'주소 확인 중';
  const body=$('ml-verdicts');body.replaceChildren();
  for(const v of state.verdicts.slice(0,20)){
    const row=document.createElement('tr'),heads=new Map((v.models||[]).map(m=>[m.head,m]));
    const values=[timeLabel(v.received_at),`${v.src} → ${v.dst}:${v.dport}`,...['flood','guess','stage'].map(h=>heads.get(h)?.label||'—'),v.dport===554?'RTSP 미검증 · 원시 분류':v.dport===554?'RTSP 미검증 · 원시 분류':v.raw_flag?'위험 예측 · 검토 필요':'Benign'];
    for(const value of values)row.append(text('td',String(value)));
    row.className=v.dport===554?'':v.raw_flag?'result-error':'result-success';body.append(row);
  }
  if(!state.verdicts.length){const row=document.createElement('tr'),cell=text('td','Flow 확정 대기 중 · 활성 영상 연결은 120초 분할 뒤 모델 결과가 갱신될 수 있습니다.');cell.colSpan=6;row.append(cell);body.append(row);}
  $('flow-summary').textContent=`분석 Flow ${state.flows} · 모델 원시 위험 예측 ${state.raw_flags} · Flow 원시 경보 ${source.model||0} · 인증 ML 경보 ${source.auth_model||0} · 연결 규칙 경고 ${source.connection_rule||0}`;
}
