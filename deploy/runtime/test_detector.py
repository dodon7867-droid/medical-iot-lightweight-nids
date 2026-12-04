#!/usr/bin/env python3
"""Native parsing/filter tests against the repository's batch alert implementation."""
import csv
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import numpy as np
import pandas as pd
from make_config import generate

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'src'))
import alerts as batch

HEADER=['Src IP','Src Port','Dst IP','Dst Port','Protocol','Timestamp_us','Flow Duration','Flow IAT Min','SYN Flag Cnt','Test signal']
CONFIG={'streak_k':3,'group_min_flows':1,'group_minutes':1,'allowlist':[{'src':'10.0.40.10','dst':'192.168.219.184','dport':554,'proto':6}]}
STUB_HEADER='''#include <stddef.h>
#define NIDS_N_FEATURES 1
#define NIDS_N_HEADS 3
typedef struct {int class_id;double class_probability,attack_probability;} NidsPrediction;
extern const char *const nids_feature_names[1];extern const char *const nids_head_names[3];
const char *nids_class_name(int,int);int nids_predict_all(const float*,size_t,NidsPrediction*);
'''
STUB='''#include "model_bundle.h"
const char *const nids_feature_names[1]={"Test signal"};
const char *const nids_head_names[3]={"flood","guess","stage"};
const char *nids_class_name(int h,int id){static const char *names[]={"Benign","Reconnaissance","Exfiltration"};return h==2?names[id]:"Benign";}
int nids_predict_all(const float *x,size_t n,NidsPrediction *p){if(n!=1)return -1;for(int i=0;i<3;i++){p[i].class_id=0;p[i].class_probability=1;p[i].attack_probability=0;}p[2].class_id=x[0]>1.5?2:x[0]>0.5?1:0;p[2].attack_probability=p[2].class_id?1:0;return 0;}
'''


def row(second,signal=1,src='203.0.113.50',syn=0,**updates):
    values=dict(zip(HEADER,[src,40000+second,'192.168.219.184',554,6,(1700000000+second)*1000000,1000,10,syn,signal]))
    values.update(updates)
    return values


class DetectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory()
        cls.folder=Path(cls.temp.name)
        (cls.folder/'model_bundle.h').write_text(STUB_HEADER)
        (cls.folder/'stub.c').write_text(STUB)
        (cls.folder/'config.json').write_text(json.dumps(CONFIG))
        generate(cls.folder/'config.json',cls.folder/'runtime_config.h')
        subprocess.run(['gcc','-O2','-Wall','-Wextra','-Werror','-DMAX_SOURCES=4','-I',str(cls.folder),str(ROOT/'deploy/runtime/detector.c'),str(cls.folder/'stub.c'),'-lm','-o',str(cls.folder/'detector')],check=True)

    @classmethod
    def tearDownClass(cls):cls.temp.cleanup()

    def invoke(self,rows,header=HEADER,args=None):
        text=io.StringIO()
        writer=csv.DictWriter(text,fieldnames=header,extrasaction='ignore',lineterminator='\n')
        writer.writeheader();writer.writerows(rows)
        result=subprocess.run([str(self.folder/'detector'),'--replay']+(args or []),input=text.getvalue(),text=True,capture_output=True)
        records=[json.loads(line) for line in result.stdout.splitlines()]
        return result,records

    def test_response_stream_preserves_benign_order_and_has_no_duplicate_alerts(self):
        rows=[row(0,1),row(1,0),row(2,2),row(3,1),row(4,1),row(5,1)]
        result,records=self.invoke(rows,args=['--response-jsonl'])
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(len(records),len(rows))
        self.assertEqual([r['label'] for r in records],['Recon','Benign','Exfiltration','Recon','Recon','Recon'])
        self.assertEqual([r['ts'] for r in records],[1700000000+i for i in range(6)])
        self.assertTrue(all(set(r)=={'ts','src','dst','dport','proto','label','why'} for r in records))
        self.assertEqual(records[2]['why'],{'Test signal':2})

    def test_response_stream_does_not_reorder_or_discard_older_timestamps(self):
        result,records=self.invoke([row(i) for i in (2,2,1,3)],args=['--response-jsonl'])
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual([r['ts'] for r in records],[1700000002,1700000002,1700000001,1700000003])

    def test_native_filter_matches_batch_streak_group_and_allowlist(self):
        rows=[row(0),row(1),row(2),row(3),row(4,0),row(5),row(6),row(7),row(8,2)]
        rows += [row(9+i,1,src='10.0.40.10') for i in range(3)]
        rows += [row(12+i,1,src='203.0.113.80') for i in range(3)]
        rows += [row(70)]
        result,records=self.invoke(rows)
        self.assertEqual(result.returncode,0,result.stderr)
        flags=np.array([r['Test signal']>0 for r in rows])
        behaviors=np.array(['Exfiltration' if r['Test signal']>1 else 'Reconnaissance' if r['Test signal']>0 else 'Benign' for r in rows])
        frame=pd.DataFrame({'cap':'fixture','src':[r['Src IP'] for r in rows],'dst':[r['Dst IP'] for r in rows],
                            'dport':[r['Dst Port'] for r in rows],'proto':6,'sec':[r['Timestamp_us']//1000000 for r in rows],
                            'flag':flags,'beh':behaviors})
        rules={'rules':CONFIG['allowlist']}
        path=self.folder/'allow.json';path.write_text(json.dumps(rules))
        mask=batch.allow_mask(frame,batch.load_allowlist(path))
        expected=batch.run(frame,N=1,M=1,k=3,allow=mask)
        expected=sorted((v['src'],v['beh'],v['sec']) for v in expected)
        actual=sorted((v['src'],v['behavior'],v['flow_time_us']//1000000) for v in records if v['type']=='alert')
        self.assertEqual(actual,expected)
        self.assertEqual(len(actual),4)

    def test_invalid_rows_and_nonfinite_preprocessing(self):
        rows=[row(0,float('nan')),row(1,**{'Flow Duration':-1}),row(2,'broken'),row(3,**{'Src IP':'invalid'}),row(4,1e300),row(5,**{'Protocol':0})]
        result,records=self.invoke(rows)
        self.assertEqual(result.returncode,0)
        verdicts=[v for v in records if v['type']=='verdict']
        self.assertEqual(len(verdicts),1)
        self.assertFalse(verdicts[0]['raw_flag'])
        self.assertIn('invalid=4',result.stderr)
        self.assertIn('negative_time=1',result.stderr)

    def test_missing_model_column_is_fatal(self):
        result,_=self.invoke([],header=HEADER[:-1])
        self.assertEqual(result.returncode,2)

    def test_connection_rule_counts_connections_not_authentication_failures(self):
        result,records=self.invoke([row(i,0,syn=2) for i in range(12)])
        self.assertEqual(result.returncode,0)
        warnings=[v for v in records if v['type']=='alert']
        self.assertEqual(len(warnings),1)
        self.assertEqual(warnings[0]['origin'],'connection_rule')
        self.assertEqual(warnings[0]['connection_count'],10)
        self.assertEqual(warnings[0]['behavior'],'Connection burst')

    def test_replay_time_must_be_monotonic(self):
        result,records=self.invoke([row(10),row(9)])
        self.assertEqual(len([v for v in records if v['type']=='verdict']),1)
        self.assertIn('invalid=1',result.stderr)

    def test_nonfinite_or_fractional_syn_counts_are_not_connection_evidence(self):
        bad=[float('inf'),float('-inf'),float('nan'),-1,0.5,1.5]*2
        result,records=self.invoke([row(i,0,syn=value) for i,value in enumerate(bad)])
        self.assertEqual(result.returncode,0)
        self.assertEqual(len([v for v in records if v['type']=='verdict']),12)
        self.assertFalse(any(v['type']=='alert' for v in records))
        self.assertTrue(all(v['connection_count']==0 for v in records if v['type']=='verdict'))

    def test_state_capacity_is_bounded(self):
        result,records=self.invoke([row(i,src=f'10.1.1.{i+1}') for i in range(8)])
        self.assertEqual(result.returncode,0)
        self.assertIn('state_evictions=4',result.stderr)


if __name__=='__main__':unittest.main()
