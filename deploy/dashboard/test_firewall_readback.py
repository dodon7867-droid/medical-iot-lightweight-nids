from pathlib import Path
import tempfile,unittest
from unittest.mock import patch
from firewall import Firewall,PolicyError
EVENT={'src':'203.0.113.50','dst':'192.0.2.5','dport':554,'proto':6}
def table(connection=False,client=False):
    return [{'set':{'name':'blocked_connections','elem':[{'elem':{'val':{'concat':['203.0.113.50','192.0.2.5',554]},'expires':118}}] if connection else []}}, {'set':{'name':'blocked_clients','elem':[{'elem':{'val':'203.0.113.50'}}] if client else []}}]
class ReadbackTests(unittest.TestCase):
    def setUp(self):self.tmp=tempfile.TemporaryDirectory();self.f=Firewall(self.tmp.name,'192.0.2.5')
    def tearDown(self):self.tmp.cleanup()
    def test_verified_block_uses_one_pre_and_one_post_snapshot(self):
        with patch.object(self.f,'snapshot',side_effect=[table(),table(True,True)]) as query,patch.object(self.f,'remote') as mutate:
            self.assertEqual(len(self.f.apply(EVENT,'block',120)),1)
            self.assertEqual(query.call_count,2);mutate.assert_called_once()
    def test_missing_client_guard_is_never_reported_as_success(self):
        with patch.object(self.f,'snapshot',side_effect=[table(),table(True,False)]),patch.object(self.f,'remote') as mutate:
            with self.assertRaises(RuntimeError):self.f.apply(EVENT,'block',120)
            mutate.assert_called_once()
    def test_missing_connection_guard_is_never_reported_as_success(self):
        with patch.object(self.f,'snapshot',side_effect=[table(),table(False,True)]),patch.object(self.f,'remote'):
            with self.assertRaises(RuntimeError):self.f.apply(EVENT,'block',120)
    def test_missing_post_table_is_not_a_successful_release(self):
        with patch.object(self.f,'snapshot',side_effect=[table(True,True),None]),patch.object(self.f,'remote'):
            with self.assertRaises(RuntimeError):self.f.apply(EVENT,'unblock',120)
    def test_normal_viewer_cannot_mutate_the_firewall(self):
        with patch.object(self.f,'remote') as mutate:
            with self.assertRaises(PolicyError):self.f.apply(dict(EVENT,src='10.0.40.10'),'block',120)
            mutate.assert_not_called()
    def test_already_released_path_needs_no_mutation(self):
        with patch.object(self.f,'snapshot',side_effect=[table(),table()]),patch.object(self.f,'remote') as mutate:
            self.assertEqual(self.f.apply(EVENT,'unblock',120),[]);mutate.assert_not_called()
if __name__=='__main__':unittest.main()
