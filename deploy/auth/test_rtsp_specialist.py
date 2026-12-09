"""Behavioral regressions; fixture vectors are tests, never training examples."""
import sys,threading,time,unittest
from pathlib import Path
from types import SimpleNamespace
sys.path.insert(0,str(Path(__file__).resolve().parent))
from rtsp_episode import EpisodeTracker,FEATURES,summarize
from rtsp_specialist import RtspSpecialist

def row(i,kind='auth_failure',src='203.0.113.50',boot='boot1'):
    return {'id':str(i),'src':src,'dst':'192.0.2.20','result':kind,'username':'fixture-user',
            'mono_ms':i*1000,'boot':boot,'ts_us':int(time.time()*1e6)+1000000}

class EpisodeTests(unittest.TestCase):
    def test_challenge_is_not_failure_and_recovery_is_recorded(self):
        values=summarize([row(1,'challenge'),row(2),row(3),row(4,'auth_success')])
        d=dict(zip(FEATURES,values));self.assertEqual(d['failure_count'],2)
        self.assertEqual(d['challenge_count'],1);self.assertEqual(d['successes_after_failure'],1)
        self.assertEqual(d['max_failure_streak'],2);self.assertAlmostEqual(d['failure_ratio'],2/3)
        self.assertNotIn('fixture-user',str(d))
    def test_idle_completion_and_source_isolation(self):
        t=EpisodeTracker();t.add(row(1),0);t.add(row(2,src='203.0.113.7'),3)
        self.assertEqual(t.flush(9),[]);done=t.flush(10)
        self.assertEqual([e['src']for e in done],['203.0.113.50']);self.assertEqual(len(t.sources),1)
    def test_duplicate_and_gateway_restart(self):
        t=EpisodeTracker();t.add(row(1),0);t.add(row(1),1)
        done=t.add(row(2,boot='boot2'),2);self.assertEqual(done[0]['events'],1)
        self.assertEqual(done[0]['reason'],'gateway_restart');self.assertEqual(t.flush(12)[0]['events'],1)
    def test_event_overflow_never_scores_truncated_episode(self):
        t=EpisodeTracker()
        for i in range(300):t.add(row(i),i/100)
        done=t.flush(14);self.assertEqual(done[0]['reason'],'event_limit')
        self.assertEqual(done[0]['events'],256)
    def test_nonfinite_or_negative_time_rejected(self):
        for value in [float('nan'),float('inf'),-1]:
            r=row(1);r['mono_ms']=value
            with self.assertRaises(ValueError):EpisodeTracker().add(r,0)

class SpecialistTests(unittest.TestCase):
    def setUp(self):
        self.events=[]
        self.app=SimpleNamespace(state=Path('/nonexistent'),lock=threading.RLock(),alert_count=0,add_event=self.events.append)
        self.meta={'features':FEATURES,'lab_qualified':True,'model_id':'fixture-v1','threshold':.8}
    def model(self,score=.9,prediction='guessing_pattern',**kw):
        result={'model_id':'fixture-v1','score':score,'threshold':.8,'prediction':prediction}
        result.update(kw)
        return RtspSpecialist(self.app,False,runner=lambda v:result,metadata=self.meta)
    def episode(self):
        t=EpisodeTracker();t.add(row(1),0);return t.flush(10)[0]
    def test_native_prediction_generates_learned_not_count_rule_event(self):
        m=self.model();m.score_episode(self.episode())
        self.assertEqual(len(self.events),1);self.assertEqual(self.events[0]['origin'],'auth_model')
        self.assertEqual(self.events[0]['features']['failure_count'],1)
        self.assertEqual(self.events[0]['runtime'],'OpenWrt native C')
    def test_typical_and_abstained_results_make_no_alert(self):
        for score,p in [(.1,'typical'),(.5,'uncertain')]:self.model(score,p).score_episode(self.episode())
        self.assertEqual(self.events,[])
    def test_mismatched_native_model_or_nonfinite_output_rejected(self):
        for kw in [{'model_id':'stale'},{'threshold':.9},{'score':float('nan')},{'prediction':'typical'}]:
            with self.assertRaises(ValueError):self.model(**kw).score_episode(self.episode())
        self.assertEqual(self.events,[])
    def test_unqualified_model_cannot_alert(self):
        self.meta['lab_qualified']=False;m=self.model();m.ingest(row(1));m.score_episode(self.episode())
        self.assertFalse(m.snapshot()['enabled']);self.assertEqual(self.events,[])
    def test_stale_log_and_incomplete_episode_not_scored(self):
        m=self.model();r=row(1);r['ts_us']=0;m.ingest(r)
        self.assertEqual(m.snapshot()['pending_episodes'],0)
        m.ingest(row(2));self.assertEqual(m.snapshot()['pending_episodes'],1)
        self.assertEqual(self.events,[])

if __name__=='__main__':unittest.main()
