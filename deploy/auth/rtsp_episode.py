"""Bounded, per-source RTSP authentication episodes from real gateway audit rows.

Only numeric summaries leave this module. Labels are provided by the controlled
scenario protocol, never derived here from failure counts or port numbers.
"""
from collections import deque
import math,time

FEATURES=['failure_count','success_count','challenge_count','failure_ratio','max_failure_streak','distinct_users','duration_s','mean_failure_gap_s','successes_after_failure']
RESULTS={'auth_failure','unauthorized_request','auth_success','challenge','challenge_refresh'}
IDLE_SECONDS=10.0

def summarize(rows):
    rows=sorted(rows,key=lambda r:r['mono_ms'])
    if not rows:raise ValueError('An episode must contain audit rows')
    failures=[];successes=challenges=streak=maximum=recoveries=0;failed=False;users=set()
    for row in rows:
        kind=row['result']
        if row.get('username'):users.add(row['username'])
        if kind in ('auth_failure','unauthorized_request'):
            failures.append(float(row['mono_ms'])/1000);streak+=1;maximum=max(maximum,streak);failed=True
        elif kind=='auth_success':successes+=1;streak=0;recoveries+=int(failed)
        elif kind in ('challenge','challenge_refresh'):challenges+=1
    count=len(failures);gaps=[b-a for a,b in zip(failures,failures[1:])]
    values=[count,successes,challenges,count/max(1,count+successes),maximum,len(users),
            (float(rows[-1]['mono_ms'])-float(rows[0]['mono_ms']))/1000,
            sum(gaps)/len(gaps) if gaps else 0.0,recoveries]
    if not all(math.isfinite(v) and v>=0 for v in values):raise ValueError('Invalid episode numeric input')
    return values

class EpisodeTracker:
    def __init__(self,idle_seconds=IDLE_SECONDS):
        self.idle_seconds=idle_seconds;self.sources={};self.seen=deque(maxlen=2048);self.seen_set=set()
    def add(self,row,observed_at=None):
        if row.get('result') not in RESULTS:return []
        if not isinstance(row.get('id'),str) or not isinstance(row.get('mono_ms'),(int,float)) or not math.isfinite(row['mono_ms']) or row['mono_ms']<0:raise ValueError('Invalid gateway record')
        if row['id'] in self.seen_set:return []
        if len(self.seen)==self.seen.maxlen:self.seen_set.discard(self.seen[0])
        self.seen.append(row['id']);self.seen_set.add(row['id'])
        now=time.monotonic() if observed_at is None else observed_at;done=self.flush(now)
        src=row['src'];old=self.sources.get(src)
        if old and old['boot']!=row.get('boot'):
            done.append(self.finish(src,'gateway_restart'));old=None
        if old is None:
            if len(self.sources)>=8:raise ValueError('Episode source bound reached')
            old={'boot':row.get('boot'),'rows':deque(maxlen=256),'updated_at':now,'dst':row['dst']};self.sources[src]=old
        old['updated_at']=now
        if len(old['rows'])==256:
            old['invalid']=True
            return done
        old['rows'].append(dict(row));old['updated_at']=now
        return done
    def finish(self,src,reason='idle'):
        state=self.sources.pop(src);rows=list(state['rows'])
        return {'src':src,'dst':state['dst'],'boot':state['boot'],'features':summarize(rows),
                'events':len(rows),'last_mono_ms':max(r['mono_ms']for r in rows),'reason':'event_limit' if state.get('invalid') else reason}
    def flush(self,observed_at=None):
        now=time.monotonic() if observed_at is None else observed_at
        return [self.finish(src) for src,s in list(self.sources.items()) if now-s['updated_at']>=self.idle_seconds]
