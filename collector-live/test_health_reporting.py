import pathlib,tempfile,json,time,datetime,unittest,subprocess,sys
from unittest.mock import patch
import live_collector as live
from health_status import health_state,persist_local,subprocess_diagnostic
from p5_core import initial_state,save_checkpoint,load_checkpoint
NOW=datetime.datetime.now(datetime.timezone.utc).isoformat()
class HealthTests(unittest.TestCase):
 def fixture(self,path):
  c=live.Collector.__new__(live.Collector);c.root=path;c.statefile=path/'state.json';c.s=initial_state('fixture');c.s.update(write_halted=False,validation_passed=True,cycles=1,last_success=NOW,executions={},inventory_complete={'count':0});c.stop=False;c.cfg={'poll_seconds':1};c.bytes=0;c.events=[];c.writes=[]
  c.emit=lambda kind,**fields:c.events.append({'kind':kind,**fields});c.health=lambda status:{'document':{'collector_status':status}};c.put_verified=lambda op:c.writes.append(op)
  def drain():c.s['wal']=None;c.s['acks']={}
  c.drain_wal=drain
  return c
 def test_successful_and_empty_cycle(self):
  for writes in [0,3]:
   with self.subTest(writes=writes),tempfile.TemporaryDirectory()as t:
    c=self.fixture(pathlib.Path(t))
    def cycle():c.s['cycles']+=1;c.stop=True
    c.cycle=cycle
    self.assertIsNone(c.run());self.assertEqual(c.s['cycles'],2);self.assertFalse(c.s['write_halted']);self.assertEqual(json.loads((c.root/'health.local.json').read_text())['state'],'stopped')
    self.assertEqual(health_state(c.s,'running',time.time()),'running')
 def test_controlled_shutdown(self):
  with tempfile.TemporaryDirectory()as t:
   c=self.fixture(pathlib.Path(t));c.stop=True;c.cycle=lambda:None;c.run();self.assertEqual(c.events[-1]['kind'],'stopped');self.assertFalse(c.s['write_halted'])
 def test_actual_cycle_empty_and_nonempty(self):
  for count in [0,3]:
   with self.subTest(operations=count),tempfile.TemporaryDirectory()as t:
    c=self.fixture(pathlib.Path(t));c.s['alerts']={};c.dry=False
    c.wazuh=lambda:None;c.scan_executions=lambda *args:None;c.details=lambda:None;c.hive=lambda:None
    c.operations=lambda:[{'document':{'example_number':i}}for i in range(count)]
    def drain():
     c.writes.extend((c.s.get('wal')or{}).get('operations',[]));c.s['wal']=None;c.s['acks']={}
    c.drain_wal=drain
    def probe(args,**kwargs):return 'true\nfalse\n'if args[0]=='docker'else''
    with patch.object(live,'bounded_output',side_effect=probe):result=c.cycle()
    self.assertEqual(result['operations'],count);self.assertEqual(c.s['cycles'],2);self.assertIsNone(c.s['wal']);self.assertFalse(c.s['write_halted']);self.assertEqual(len(c.writes),count+1)
 def failure(self,error):
  with tempfile.TemporaryDirectory()as t:
   c=self.fixture(pathlib.Path(t))
   def fail():raise error
   c.cycle=fail;self.assertEqual(c.run(),2);self.assertTrue(load_checkpoint(c.statefile)['write_halted']);self.assertFalse(c.s['validation_passed']);self.assertFalse(c.writes)
   record=json.loads((c.root/'health.local.json').read_text());self.assertEqual(record['state'],'halted');self.assertNotIn('MOCK-SENSITIVE',json.dumps(record)+json.dumps(c.events))
 def test_validation_failure(self):self.failure(live.Fatal('RELEASE_HASH_DRIFT'))
 def test_called_process_error(self):self.failure(subprocess.CalledProcessError(2,['docker','exec','ai-engine','python'],stderr='pthread_create failed MOCK-SENSITIVE'))
 def test_json_decode_error(self):self.failure(json.JSONDecodeError('MOCK-SENSITIVE','MOCK-SENSITIVE',1))
 def test_halted_checkpoint_blocks_network_write(self):
  with tempfile.TemporaryDirectory()as t:
   c=self.fixture(pathlib.Path(t));c.s['write_halted']=True;c.dry=False;c.budget=lambda:None
   with self.assertRaisesRegex(live.Fatal,'CHECKPOINT_WRITE_HALTED'):c.index('writer','soc-llm-health','/_doc/forbidden','PUT',{})
 def test_indexer_unavailable(self):
  with tempfile.TemporaryDirectory()as t:
   c=self.fixture(pathlib.Path(t));states=[]
   def fail():c.stop=True;raise ConnectionError('source unavailable')
   def local(*args,**kw):states.append(args[2]);return persist_local(*args,**kw)
   c.cycle=fail
   with patch.object(live,'persist_local',local):c.run()
   self.assertIn('degraded',states);self.assertFalse(c.s['write_halted'])
 def test_stale_heartbeat(self):
  c={'write_halted':False,'validation_passed':True,'last_success':'2000-01-01T00:00:00+00:00'};self.assertEqual(health_state(c,'running',time.time()),'stale')
 def restart(self,halted):
  with tempfile.TemporaryDirectory()as t:
   root=pathlib.Path(t);s=initial_state('fixture');s.update(write_halted=halted,validation_passed=False);save_checkpoint(root/'state.json',s)
   cfg=json.loads((live.HERE/'runtime-config.json').read_text());cfg['state_dir']=str(root);config=root/'config.json';config.write_text(json.dumps(cfg))
   class FakeSession:
    def close(self):pass
   with patch.object(live,'ManagerSession',FakeSession),patch.object(live.Collector,'verify_release'),patch.object(live.Collector,'verify_baseline'),patch.object(live.Collector,'verify_accounts'),patch.object(live.Collector,'verify_protected'):
    if halted:
     with self.assertRaisesRegex(live.Fatal,'P5_CHECKPOINT_HALTED_NO_AUTO_RESET'):live.Collector(str(config),dry=True)
     self.assertTrue(load_checkpoint(root/'state.json')['write_halted'])
    else:
     c=live.Collector(str(config),dry=True);self.assertTrue(c.s['validation_passed']);c.session.close();c.lock.close()
 def test_restart_clean_shutdown(self):self.restart(False)
 def test_restart_safety_halt(self):self.restart(True)
 def test_projection_states(self):
  s={'write_halted':False,'validation_passed':True,'last_success':NOW}
  self.assertEqual(health_state(s,'backoff',time.time()),'degraded');self.assertEqual(health_state(s,'stopped',time.time()),'stopped');self.assertEqual(health_state({**s,'write_halted':True},'running',time.time()),'halted');self.assertEqual(health_state({**s,'last_success':None},'running',time.time()),'unknown')
 def test_subprocess_diagnostic_redaction(self):
  e=subprocess.CalledProcessError(2,['docker','exec','ai-engine','python','MOCK-SENSITIVE'],stderr='pthread_create failed MOCK-SENSITIVE');r=subprocess_diagnostic(e);self.assertEqual(r['operation'],'baseline_ai_source_digest');self.assertTrue(r['pthread_create_failed']);self.assertNotIn('MOCK-SENSITIVE',json.dumps(r))
if __name__=='__main__':unittest.main()
