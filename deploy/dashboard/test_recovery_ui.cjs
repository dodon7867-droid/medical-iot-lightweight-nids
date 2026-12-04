'use strict';
// Test status-request cancellation without a browser or camera.
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),vm=require('node:vm');
const source=fs.readFileSync(process.argv[2]||path.join(__dirname,'static','app.js'),'utf8');
function deferred(){let resolve,reject;const promise=new Promise((a,b)=>{resolve=a;reject=b;});return {promise,resolve,reject};}
function fixture(){
  const calls=[],timers=new Map();let next=0;
  const context=vm.createContext({AbortController,Date,Error,JSON,setTimeout:fn=>{timers.set(++next,fn);return next;},clearTimeout:id=>timers.delete(id),
    fetch:(url,options)=>{const pending=deferred();options.signal.addEventListener('abort',()=>pending.reject(Object.assign(new Error('aborted'),{name:'AbortError'})));calls.push({url,options,pending});return pending.promise;}});
  vm.runInContext(`let csrf=null,testToken=null,authenticated=false,trialAuthenticated=false,current=null,busy=false,connected=false,sessionChecked=0;const renders=[];let disconnects=0;function render(s){renders.push(s);}function disconnected(){disconnects++;}function $(id){return {};}`,context);
  vm.runInContext(source.slice(source.indexOf('let pollController='),source.indexOf('function showReview('))+source.slice(source.indexOf('function refreshImages('),source.indexOf('async function login(')),context);
  const answer=(index,body)=>calls[index].pending.resolve({ok:true,status:200,json:async()=>body});
  return {context,calls,timers,answer,read:text=>vm.runInContext(text,context)};
}
const flush=()=>new Promise(resolve=>setImmediate(resolve));
async function run(){
  {
    const f=fixture(),old=f.read('poll()');await flush();const current=f.read('poll(true)');await flush();
    assert(f.calls[0].options.signal.aborted);f.answer(1,{authenticated:true,csrf:'fixture',test_csrf:'test'});await flush();f.answer(2,{marker:'new'});
    await Promise.all([old,current]);assert.equal(f.read('disconnects'),0);assert.equal(f.read('busy'),false);assert.equal(f.read('renders[0].marker'),'new');
  }
  {
    const f=fixture(),body=deferred(),old=f.read('poll()');await flush();f.calls[0].pending.resolve({ok:true,status:200,json:()=>body.promise});await flush();
    const current=f.read('poll(true)');await flush();f.answer(1,{authenticated:true,csrf:'current',test_csrf:'current-test'});await flush();f.answer(2,{marker:'current'});await current;
    body.resolve({authenticated:false,csrf:null,test_csrf:'stale'});await old;
    assert.equal(f.read('authenticated'),true);assert.equal(f.read('csrf'),'current');assert.equal(f.read('renders.length'),1);
  }
  {
    const f=fixture(),request=f.read("request('/api/state')");const rejected=assert.rejects(request,/응답이 지연/);await flush();assert.equal(f.timers.size,1);
    [...f.timers.values()][0]();await rejected;assert.equal(f.timers.size,0);
  }
  console.log('PASS: 3 refresh cancellation, stale-session and timeout checks');
}
run().catch(error=>{console.error(error);process.exitCode=1;});
