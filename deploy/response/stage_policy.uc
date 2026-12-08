// WBS16: accumulate distinct observed stages per source, independent of arrival order.
function create(config, limit, restored) {
    let sources=restored||{};
    let ranks={'Recon':1,'Login guess':2,'Service flood':2,'Lateral movement':3,'Exfiltration':4};
    function reset(src) { delete sources[src]; }
    function evaluate(src,label,now) {
        let rank=ranks[label];
        if(!rank)return false;
        if(!sources[src]) {
            if(length(keys(sources))>=limit) {
                let oldest=null;
                for(let k,s in sources)if(oldest==null||s.used<sources[oldest].used)oldest=k;
                delete sources[oldest];
            }
            sources[src]={seen:{},used:now};
        }
        let s=sources[src];
        s.seen[sprintf('%d',rank)]=true;s.used=now;
        return length(keys(s.seen))>=2;
    }
    return {evaluate:evaluate,reset:reset,state:sources};
}
export {create};
