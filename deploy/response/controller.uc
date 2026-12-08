// WBS 8 + 16: stage accumulation, device protections and JSON event log.
import * as fs from 'fs';
import * as loop from 'uloop';
import { create, timestamp } from './alert_filter.uc';
import { create as create_policy } from './stage_policy.uc';
const HOME = '/opt/nids-response', TMP = '/tmp/nids';
const cfg = json(fs.readfile(HOME + '/config.json'));
const boot = trim(fs.readfile('/proc/sys/kernel/random/boot_id'));
function mono() { return int(split(fs.readfile('/proc/uptime'), ' ')[0]); }
function ip(s) {
    if (type(s) != 'string' || !match(s,/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/)) return false;
    for (let p in split(s,'.')) if (int(p)>255 || sprintf('%d',int(p))!=p) return false;
    return true;
}
function internal(s) { return match(s,/^10\.0\./) != null; }
function quote(s) { return "'" + replace(s,/'/g,"'\\''") + "'"; }
function cmd(args) {
    let p=fs.popen(join(' ',map(args,quote)),'r');
    if (!p) return {code:-1,text:''};
    let text=p.read('all'); return {code:p.close(),text:text};
}
function atomic(path,text) {
    if (!fs.writefile(path+'.new',text) || !fs.rename(path+'.new',path)) die('Cannot write '+path);
}
function nft(batch) {
    atomic(TMP+'/operation.nft',batch+'\n');
    return cmd(['nft','-f',TMP+'/operation.nft']).code==0;
}
function iso(t) {
    let d=gmtime(t);
    return sprintf('%04d-%02d-%02dT%02d:%02d:%02dZ',d.year,d.mon,d.mday,d.hour,d.min,d.sec);
}
let devices={},held={},repeats={},filter_state={},seen_login={},seen_exposure={},action_times=[];
let model_filter,stage_policy,stage_state={};
let totals={verdicts:0,rejected:0,actions:0};
let records=filter(split(fs.readfile(TMP+'/events.jsonl')||'','\n'),x=>length(x));
for (let line in split(fs.readfile(HOME+'/devices.csv'),'\n')) {
    let p=split(trim(line),','); if(length(p)!=5 || !ip(p[1])) continue;
    devices[p[1]]={name:p[0],tier:int(p[3]),never:p[4]=='true'};
}
function protected(ipaddr) { return devices[ipaddr] && (devices[ipaddr].never || devices[ipaddr].tier==1); }
function related(v) {
    let s=devices[v.src],d=devices[v.dst];
    return internal(v.src) && s && s.tier>0 ? s : d;
}
function save() {
    atomic(TMP+'/state.json',sprintf('%J',{boot:boot,held:held,repeats:repeats,filter_state:model_filter.state,filter_config:cfg.alert_grouping,
        stage_state:stage_policy.state,stage_config:cfg.stage_accumulation,policy_version:16,
        seen_login:seen_login,seen_exposure:seen_exposure,action_times:action_times,totals:totals}));
}
function emit(v,tier,action,until,note) {
    let stages={'Recon':'정찰','Login guess':'초기 침투','Service flood':'초기 침투',
        'Lateral movement':'내부 확산','Exfiltration':'유출','Exposure':'노출','Off-profile':'명세 밖'};
    let names={'Recon':'정찰 추정','Login guess':'로그인 반복 접속 추정','Service flood':'서비스 폭주 추정',
        'Lateral movement':'내부 확산 추정','Exfiltration':'유출 추정','Exposure':'관리 포트 외부 노출',
        'Off-profile':'평소에 없던 연결(통신 명세 밖)'};
    let d=related(v),display={camera:'진료실 카메라',server:'진료 서버',monitor:'환자 모니터',admin:'관리자 PC'};
    let name=d ? (display[d.name]||d.name) : '미등록 통신';
    let advice=v.label=='Exposure' ? '기본 계정·비밀번호 변경, 포트포워딩·UPnP 해제, 외부 유지보수 계정·불필요한 Telnet·FTP 비활성화, 펌웨어 갱신' :
        v.label=='Off-profile' ? '평소 업무에 없는 연결: 해당 기기의 접속 기록 확인, 정상 업무면 통신 명세에 추가(재학습)' :
        '기기 설정·접속 기록 확인, 기본 비밀번호 변경, 불필요한 외부 관리 포트 해제';
    let stamp=action=='unblock'||v.ts==null ? iso(time()) : (type(v.ts)=='int'?iso(v.ts):v.ts);
    let e={ts:stamp,src:v.src,dst:v.dst,dport:v.dport,tier:tier,label:v.label,
        stage:stages[v.label]||'',action:action,until:until?iso(until):'',why:v.why||{},
        notify:action!='alert'||!v._model||v._alert==true,
        qualified:!v._model||v._qualified==true,
        msg:name+': '+v.src+' → '+v.dst+':'+v.dport+', '+(names[v.label]||v.label)+' → '+note,advice:advice};
    // Leave room for OpenWrt syslog headers. Trim optional feature pairs,
    // keeping the same complete JSON in both local and remote logs.
    let text=sprintf('%J',e);
    while(length(text)>900 && length(keys(e.why))) {
        let fields=keys(e.why);delete e.why[fields[-1]];text=sprintf('%J',e);
    }
    if(length(text)>900){warn('Event exceeds syslog budget\n');return;}
    push(records,text);
    while(length(records)>cfg.max_records) shift(records);
    atomic(TMP+'/events.jsonl',join('\n',records)+'\n');
    cmd(['logger','-t','nids',text]);
}
function alert(v,tier,note,immediate) {
    // Record even sub-streak and notification-suppressed attack verdicts.
    // notify=false distinguishes an audit record from an operator notification.
    emit(v,tier,'alert',0,note);
}
function apply(v,from_kernel,evidence) {
    let src=devices[v.src],dst=devices[v.dst],asset=related(v),tier=asset?asset.tier:0,now=mono();
    let key=(from_kernel?'kernel|':'model|')+v.src+'|'+v.dst;
    if(v.label=='Benign') { delete repeats[key];return; }
    let target=null;
    // Explicit WBS16 exception: profile reports do not enter the model streak.
    if(v.label=='Off-profile') {
        if(internal(v.src) && src && src.tier==3 && !protected(v.src))target='quarantine';
        else {alert(v,tier,'명세 밖 연결, 알림만',true);return;}
    }
    if(protected(v.src) || (v.label!='Off-profile' && dst && dst.tier==1)) {
        alert(v,tier,'차단 금지, 알림만',false);return;
    }
    // An external flow cannot establish an internal-source attack stage.
    if(!internal(v.src) && index(['Lateral movement','Exfiltration'],v.label)>=0) {
        alert(v,tier,'외부 출발 내부 확산·유출 판정, 알림만',false);return;
    }
    if(tier<1||tier>3) {alert(v,tier,'미등록 기기, 기록만(자동 대응 없음)',false);return;}
    if(v.label!='Off-profile') {
        let progressed=stage_policy.evaluate(v.src,v.label,now);
        if(!from_kernel && !v._qualified) {
            alert(v,tier,'연속 2회 미달, 기록만(자동 대응 없음)',false);return;
        }
        if(!progressed) {alert(v,tier,'한 단계만 관측, 알림만',false);return;}
        target='blocklist';
    }
    action_times=filter(action_times,t=>now-t<60);
    if(length(action_times)>=cfg.actions_per_60s) { alert(v,tier,'60초 대응 상한 도달, 알림만',true);return; }
    let id=target+'|'+v.src,old=held[id];
    if(!old && length(keys(held))>=cfg.max_state_entries) { alert(v,tier,'대응 목록 상한 도달, 알림만',true);return; }
    let duration=old ? min(cfg.max_block_seconds,old.duration*cfg.repeat_multiplier) : cfg.block_seconds;
    if(!nft('destroy element inet nids '+target+' { '+v.src+' }\nadd element inet nids '+target+' { '+v.src+' timeout '+duration+'s }')) {
        alert(v,tier,'방화벽 적용 실패, 알림만',true);return;
    }
    push(action_times,now);totals.actions++;
    held[id]={set:target,ip:v.src,duration:duration,expires:mono()+duration,
        first_mono:old?old.first_mono:now,last_action_mono:now,tier:tier,v:v};
    emit(v,tier,target=='quarantine'?'quarantine':'block',time()+duration,
        sprintf('%d초 %s%s',duration,target=='quarantine'?'카메라 격리':'출발지 차단',old?'(재탐지 연장)':''));
}
function release(id,manual) {
    let a=held[id];if(!a)return;
    if(manual && !nft('destroy element inet nids '+a.set+' { '+a.ip+' }'))return;
    emit(a.v,a.tier,'unblock',0,manual?'수동 해제':'커널 timeout 만료, 자동 해제');delete held[id];
    stage_policy.reset(a.ip);
    delete model_filter.state[a.ip];
}
function elements(name) {
    let r=cmd(['nft','-j','list','set','inet','nids',name]);if(r.code)return null;
    let result=[];
    try {
        let j=json(r.text);
        for(let item in j.nftables||[]) if(item.set) for(let raw in item.set.elem||[]) {
            let entry=raw.elem||raw,val=entry.val||entry;
            if(val.concat) push(result,{key:val.concat,packets:entry.counter?entry.counter.packets:0,
                expires_seconds:entry.expires||0});
        }
    } catch(e) { warn('nft JSON parse error\n');return null; }
    return result;
}
let last_login=-100000,last_exposure=-100000;
function observe() {
    let now=mono();
    if(now-last_login>=cfg.login_poll_seconds) {
        last_login=now;
        for(let e in elements('login_try')||[]) {
            let a=e.key,k=join('|',a),previous=seen_login[k]||{count:0,used:now};
            if(!ip(a[0])||!ip(a[1])||length(a)!=3)continue;
            let deadline=now+e.expires_seconds;
            if(e.packets<previous.count || (previous.deadline!=null && deadline>previous.deadline+2))previous.count=0;
            let delta=e.packets-max(previous.count,cfg.login_connections_per_60s);
            seen_login[k]={count:e.packets,used:now,deadline:deadline};
            if(delta<=0)continue;
            if(!nft('destroy element inet nids guessers { '+join(' . ',a)+' }\nadd element inet nids guessers { '+join(' . ',a)+' timeout 30m }'))continue;
            apply({src:a[0],dst:a[1],dport:int(a[2]),label:'Login guess',why:{
                login_connections_in_60s_bucket:e.packets,
                over_limit_new_connections:delta,threshold:cfg.login_connections_per_60s,
                window_seconds:60}},true,delta);
        }
    }
    if(now-last_exposure>=cfg.exposure_poll_seconds) {
        last_exposure=now;
        for(let e in elements('exposed')||[]) {
            let a=e.key,k=a[1]+'|'+a[2];
            if(length(a)!=3||!ip(a[0])||!ip(a[1])||!devices[a[1]]||devices[a[1]].tier!=3)continue;
            if(seen_exposure[k]!=null && now-seen_exposure[k]<86400)continue;
            seen_exposure[k]=now;
            emit({src:a[0],dst:a[1],dport:int(a[2]),label:'Exposure',why:{established_connection:1}},3,'alert',0,'외부 관리 포트 노출, 공격 전 예방 알림');
        }
    }
}
function ingest(v) {
    if(type(v)!='object'){totals.rejected++;return;}
    if(v.op=='release') {
        if(v.ip=='all') {
            for(let k in keys(held)) release(k,true);
            nft('flush set inet nids blocklist\nflush set inet nids quarantine');
            for(let k in keys(stage_policy.state))stage_policy.reset(k);
            for(let k in keys(model_filter.state))delete model_filter.state[k];
        }
        else if(ip(v.ip)) {
            release('blocklist|'+v.ip,true);release('quarantine|'+v.ip,true);
            nft('destroy element inet nids blocklist { '+v.ip+' }\ndestroy element inet nids quarantine { '+v.ip+' }');
            stage_policy.reset(v.ip);delete model_filter.state[v.ip];
        }
        return;
    }
    let aliases={'Reconnaissance':'Recon','MQTT attack':'Service flood',
        'Device PW guess':'Login guess','Server SSH guess':'Login guess'};
    let label=aliases[v.label]||v.label;
    if(!ip(v.src)||!ip(v.dst)||type(v.dport)!='int'||v.dport<0||v.dport>65535||
       index(['Benign','Recon','Service flood','Login guess','Lateral movement','Exfiltration','Off-profile'],label)<0||
       timestamp(v.ts)==null) {totals.rejected++;return;}
    totals.verdicts++;
    let why={},n=0;
    if(type(v.why)=='object')for(let k,val in v.why) {
        if(++n>8)break;
        if(length(k)<=48 && (type(val)=='int'||type(val)=='double'))why[k]=val;
    }
    // Do not trust caller-supplied tier, action, kernel flags or ordering.
    let clean={ts:v.ts,src:v.src,dst:v.dst,dport:v.dport,label:label,why:why};
    // Profile reports have their own deduplication and never enter the model streak.
    if(label=='Off-profile') {apply(clean,false,1);return;}
    // WBS7 src/s08_alert_filters.py normalizes model names before grouping.
    let decision=model_filter.evaluate(clean,timestamp(v.ts));
    clean._model=true;clean._candidate=decision.candidate;
    clean._qualified=decision.qualified;clean._alert=decision.alert;
    apply(clean,false,1);
}
function tick() {
    let q=fs.glob(TMP+'/inbox/*.json')||[];sort(q);
    for(let path in slice(q,0,64)) {
        let text=fs.readfile(path,4097);
        try {if(text==null||length(text)>4096)totals.rejected++;else ingest(json(text));}
        catch(e){totals.rejected++;warn('Rejected input: '+e+'\n');}
        fs.unlink(path);
    }
    let now=mono();
    for(let id in keys(held)) if(now>=held[id].expires) {
        let a=held[id],r=cmd(['nft','get','element','inet','nids',a.set,'{ '+a.ip+' }']);
        if(r.code!=0)release(id,false);
    }
    observe();
    for(let k in keys(repeats))if(!length(repeats[k])||now-repeats[k][-1]>=cfg.tier2_window_seconds)delete repeats[k];
    for(let k in keys(seen_login))if(now-seen_login[k].used>1800)delete seen_login[k];
    for(let k in keys(seen_exposure))if(now-seen_exposure[k]>=86400)delete seen_exposure[k];
    save();
}
for(let k in ['block_seconds','repeat_multiplier','max_block_seconds','actions_per_60s','tier2_hits',
    'tier2_window_seconds','login_connections_per_60s','login_poll_seconds',
    'exposure_poll_seconds','max_records','max_state_entries'])
    if(type(cfg[k])!='int'||cfg[k]<1||cfg[k]>86400)die('Invalid config: '+k);
if(cfg.max_records>500||cfg.max_state_entries>4096||cfg.max_block_seconds<cfg.block_seconds)die('Invalid safety limits');
if(type(cfg.stage_accumulation)!='object'||cfg.stage_accumulation.policy!='observed_stages')
    die('Invalid stage_accumulation');
let grouping=cfg.alert_grouping;
if(type(grouping)!='object'||type(grouping.enabled)!='bool'||
   type(grouping.window_seconds)!='int'||grouping.window_seconds<1||grouping.window_seconds>86400||
   type(grouping.min_hits)!='int'||grouping.min_hits<1||grouping.min_hits>4096||
   type(grouping.streak_k)!='int'||grouping.streak_k<1||grouping.streak_k>4096||
   type(grouping.allowlist)!='array'||length(grouping.allowlist)!=0)
    die('Invalid alert_grouping (final allowlist must be empty)');
let old=fs.readfile(TMP+'/state.json');
if(old)try {
    let s=json(old);
    if(s.boot==boot) {
        held=s.held||{};repeats=s.repeats||{};
        if(sprintf('%J',s.filter_config)==sprintf('%J',cfg.alert_grouping))filter_state=s.filter_state||{};
        if(s.policy_version==16 && sprintf('%J',s.stage_config)==sprintf('%J',cfg.stage_accumulation))
            stage_state=s.stage_state||{};
        seen_login=s.seen_login||{};seen_exposure=s.seen_exposure||{};action_times=s.action_times||[];
    }
}catch(e){warn('Invalid previous state ignored\n');}
model_filter=create(grouping,cfg.max_state_entries,filter_state);
stage_policy=create_policy(cfg.stage_accumulation,cfg.max_state_entries,stage_state);
fs.writefile('/var/run/nids-response.pid',fs.readlink('/proc/self')+'\n');
loop.init();let timer;
timer=loop.timer(100,function(){tick();timer.set(1000);});loop.run();
