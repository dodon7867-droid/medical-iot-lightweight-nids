'use strict';
const LiveContract = (() => {
  function candidate(state,now=Date.now()/1000){
    const trial=state.auth?.source_ip,camera=state.camera;
    return (state.events||[]).filter(e=>e.origin==='auth_model' && e.runtime==='OpenWrt native C' && e.model_qualified===true && e.actionable===true && !e.demo && e.source!=='scenario-replay' && e.src===trial && e.dst===camera && e.dport===554 && e.proto===6 && /^[a-f0-9]{24,64}$/i.test(e.id||'') && Number.isFinite(e.received_at) && now-e.received_at<=900 && now-e.received_at>=-5 && Number.isFinite(e.score) && Number.isFinite(e.threshold) && e.score>=e.threshold).sort((a,b)=>b.received_at-a.received_at)[0]||null;
  }
  function activeTrialBlock(state){return (state.blocks||[]).some(b=>b.src===state.auth?.source_ip&&b.dst===state.camera&&b.dport===554);}
  function viewerAllowed(role,state,operator,trialCookie){return role==='admin'?operator:!!(state.auth?.session_authorized&&(operator||trialCookie));}
  function auditResult(row){
    const names={challenge:'401 challenge (not a password failure)',challenge_refresh:'Nonce refresh (not a password failure)',auth_success:'Authentication accepted',auth_failure:'Authentication rejected',unauthorized_request:'Unauthenticated request denied',authentication_not_required:'Authentication configuration needs review',protocol_response:'RTSP protocol response',ip_block:'Operator-approved IP block',session_end:'Operator ended trial session',ip_unblock:'Operator-approved release',access_blocked:'Connection denied by IP block'};
    return names[row.result]||'Router audit event';
  }
  function auditTime(row){const n=Number(row.ts_us);return Number.isFinite(n)&&n>0?n/1e6:null;}
  function latestTrial(state){return (state.auth?.rtsp_model?.latest||[]).find(x=>x.src===state.auth?.source_ip)||null;}
  function batches(repeat){if(![1,3,6].includes(repeat))throw new Error('Unsupported attempt count');return repeat===6?[3,3]:[repeat];}
  return {candidate,activeTrialBlock,viewerAllowed,auditResult,auditTime,latestTrial,batches};
})();
if(typeof module!=='undefined'&&module.exports)module.exports=LiveContract;
