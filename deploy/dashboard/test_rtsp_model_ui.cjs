'use strict';
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict'),path=require('node:path');
class Element{
  constructor(){this.textContent='';this.children=[];}
  append(...children){this.children.push(...children);}
  replaceChildren(...children){this.children=children;}
  addEventListener(){}
}
const elements=new Map(),get=id=>{if(!elements.has(id))elements.set(id,new Element());return elements.get(id);};
const text=(tag,content,klass)=>Object.assign(new Element(),{textContent:content,className:klass});
const ctx=vm.createContext({$:get,text,authenticated:false,statusNames:{pending:'검토 대기'},timeLabel:()=>'',document:{createElement:()=>new Element()}});
vm.runInContext(fs.readFileSync(path.join(__dirname,'static/model.js'),'utf8'),ctx);
const evaluate=s=>vm.runInContext(s,ctx);
assert.match(evaluate("evidenceLabel({origin:'model',dport:554})"),/RTSP 공격 종류 미검증/);
assert.match(evaluate("evidenceLabel({origin:'auth_model'})"),/인증 전용 ML/);
assert.doesNotMatch(evaluate("evidenceLabel({origin:'auth_rule'})"),/ML/);
ctx.state={alert_sources:{model:7,auth_model:2},model:{features:[],n_features:7},auth:{rtsp_model:{enabled:true,model_id:'fixture-v1',runtime:'OpenWrt native C',scored:4,pending_episodes:1,latest:[{src:'test',prediction:'uncertain',score:.5,features:{failure_count:3}}]}},verdicts:[],flows:10,raw_flags:2};
evaluate('renderModelEvidence(state)');
assert.equal(get('traffic-alert-count').textContent,'2');
assert.match(get('rtsp-model-latest').textContent,/판단 보류/);
assert.match(get('rtsp-model-info').textContent,/WSL.*OpenWrt native C/);
ctx.state.auth.rtsp_model={enabled:false,error:'validation gate failed'};evaluate('renderModelEvidence(state)');
assert.match(get('rtsp-model-info').textContent,/미활성.*validation gate failed/);
console.log('PASS: RTSP ML counters, abstention, native runtime, qualification and raw Flow diagnostics are distinct');
