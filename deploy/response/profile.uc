// WBS 14 (communication profile, router side): report new connections outside the learned profile
// (set offprofile of table inet nids_profile, filled by profile_setup.uc's rules) to the response module.
// Each report is a verdict line with label 'Off-profile' in controller.uc's inbox, as responder writes it.
// One report per (initiator, responder) pair per 10 minutes, at most 20 a minute (a scan from inside
// stays one line per target).
import * as fs from 'fs';
import * as loop from 'uloop';
const TMP='/tmp/nids',INBOX=TMP+'/inbox',PAIR_QUIET=600,MAX_PER_MIN=20;
function mono() { return int(split(fs.readfile('/proc/uptime'),' ')[0]); }
function ip(s) {
    if (type(s)!='string' || !match(s,/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/)) return false;
    for (let p in split(s,'.')) if (int(p)>255 || sprintf('%d',int(p))!=p) return false;
    return true;
}
function elements() {
    let p=fs.popen('nft -j list set inet nids_profile offprofile 2>/dev/null','r');
    if(!p) return null;
    let text=p.read('all'); if(p.close()!=0) return null;
    let result=[];
    try {
        let j=json(text);
        for(let item in j.nftables||[]) if(item.set) for(let raw in item.set.elem||[]) {
            let entry=raw.elem||raw,val=entry.val||entry;
            if(val.concat && length(val.concat)==4)
                push(result,{key:val.concat,packets:entry.counter?entry.counter.packets:0});
        }
    } catch(e) { warn('nft JSON parse error\n');return null; }
    return result;
}
const pid=fs.readlink('/proc/self');
let keys_n=int(trim(fs.readfile(TMP+'/profile_keys')||'0')),seen={},pairs={},sent=[],seq=0;
function send(v) {
    if(length(fs.glob(INBOX+'/*.json')||[])>=256) { warn('Inbox full, off-profile report dropped\n');return false; }
    let base=sprintf('%s/%d-%s-p%09d',INBOX,time(),pid,++seq);
    if(!fs.writefile(base+'.tmp',sprintf('%J\n',v)) || !fs.rename(base+'.tmp',base+'.json')) {
        warn('Cannot write to the inbox\n');return false;
    }
    return true;
}
function tick() {
    let list=elements();if(list==null)return;
    let now=mono(),present={};
    sent=filter(sent,t=>now-t<60);
    for(let e in list) {
        let a=e.key,pr=(a[2]=='tcp'||a[2]==6)?'tcp':((a[2]=='udp'||a[2]==17)?'udp':null);
        if(!ip(a[0])||!ip(a[1])||!pr||type(a[3])!='int')continue;
        let k=join('|',[a[0],a[1],pr,a[3]]);present[k]=true;
        if(seen[k])continue;
        let pk=a[0]+'|'+a[1],p=pairs[pk];
        if(p && now-p.last<PAIR_QUIET) { seen[k]=now;p.more++;continue; }
        if(length(sent)>=MAX_PER_MIN)continue;          // retried at the next tick
        let why={new_connections:e.packets,profile_keys:keys_n};
        if(pr=='udp')why.udp=1;
        if(!send({ts:time(),src:a[0],dst:a[1],dport:a[3],label:'Off-profile',why:why}))continue;
        seen[k]=now;pairs[pk]={last:now,more:0};push(sent,now);
    }
    // An entry leaves the kernel set 10 min after its last new connection; report it again if it returns.
    for(let k in keys(seen)) if(!present[k]) delete seen[k];
    for(let k in keys(pairs)) if(now-pairs[k].last>=PAIR_QUIET) delete pairs[k];
}
loop.init();let timer;
timer=loop.timer(500,function(){tick();timer.set(2000);});loop.run();
