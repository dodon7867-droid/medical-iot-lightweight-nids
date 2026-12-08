// WBS7 final settings (6806f8d): allowlist -> source streak -> source/behavior grouping.
// Allowlist and streak qualify model evidence. Grouping only deduplicates
// operator notifications and must not stop an already-qualified response.
function timestamp(value) {
    if(type(value)=='int')return value>=0 && value<=253402300799?value:null;
    if(type(value)!='string')return null;
    let a=match(value,/^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})$/);
    if(!a)return null;
    let y=int(a[1]),m=int(a[2]),d=int(a[3]),hh=int(a[4]),mm=int(a[5]),ss=int(a[6]);
    let leap=y%4==0 && (y%100!=0 || y%400==0),days=[31,leap?29:28,31,30,31,30,31,31,30,31,30,31];
    if(y<1||m<1||m>12||d<1||d>days[m-1]||hh>23||mm>59||ss>59)return null;
    let zone=a[8],offset=0;
    if(zone!='Z') {
        let zh=int(substr(zone,1,2)),zm=int(substr(zone,4,2));
        if(zh>23||zm>59)return null;
        offset=(zh*60+zm)*60*(substr(zone,0,1)=='+'?1:-1);
    }
    y-=m<=2?1:0;
    let era=int(y/400),yoe=y-era*400,mp=m+(m>2?-3:9);
    let doy=int((153*mp+2)/5)+d-1,doe=yoe*365+int(yoe/4)-int(yoe/100)+doy;
    let seconds=(era*146097+doe-719468)*86400+hh*3600+mm*60+ss-offset;
    return seconds>=0 && seconds<=253402300799?seconds:null;
}

function create(config,limit,restored) {
    let sources=restored||{};
    function evaluate(v,sec) {
        if(!config.enabled)return {candidate:v.label!='Benign',qualified:v.label!='Benign',alert:v.label!='Benign'};
        if(!sources[v.src]) {
            if(length(keys(sources))>=limit) {
                let oldest=null;for(let k,s in sources)if(oldest==null||s.used<sources[oldest].used)oldest=k;
                delete sources[oldest];
            }
            sources[v.src]={streak:0,groups:{},used:sec};
        }
        let state=sources[v.src];
        // Late verdicts still reach the response policy; do not move the
        // notification clock backwards. Ordered input matches WBS7 exactly.
        sec=max(sec,state.used);state.used=sec;
        let allowed=false;
        for(let r in config.allowlist)if(v.src==r.src && v.dst==r.dst && v.dport==r.dport && v.proto==r.proto)allowed=true;
        if(v.label=='Benign'||allowed){state.streak=0;return {candidate:false,qualified:false,alert:false};}
        state.streak=min(state.streak+1,config.streak_k);
        if(state.streak<config.streak_k)return {candidate:true,qualified:false,alert:false};
        let q=state.groups[v.label]||{hits:[],last:null};state.groups[v.label]=q;
        push(q.hits,sec);q.hits=filter(q.hits,t=>sec-t<=config.window_seconds);
        while(length(q.hits)>config.min_hits)shift(q.hits);
        if(length(q.hits)>=config.min_hits && (q.last==null||sec-q.last>config.window_seconds)) {
            q.last=sec;q.hits=[];return {candidate:true,qualified:true,alert:true};
        }
        return {candidate:true,qualified:true,alert:false};
    }
    return {evaluate:evaluate,take:function(v,sec){return evaluate(v,sec).alert;},state:sources};
}
export {timestamp,create};
