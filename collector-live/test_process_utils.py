import subprocess,unittest
from unittest.mock import patch
from process_utils import bounded_output
from health_status import subprocess_diagnostic
class ProcessTests(unittest.TestCase):
 def test_go_cap_timeout_and_capture(self):
  with patch('process_utils.subprocess.run',return_value=subprocess.CompletedProcess(['docker'],0,'true\nfalse\n',''))as run:
   self.assertEqual(bounded_output(['docker','exec','ai-engine','printenv','AI_TRIAGE_ONLY','AR_ENABLED'],timeout=8,text=True),'true\nfalse\n')
  kw=run.call_args.kwargs;self.assertEqual(kw['env']['GOMAXPROCS'],'2');self.assertEqual(kw['timeout'],8);self.assertTrue(kw['check']);self.assertEqual(kw['stderr'],subprocess.PIPE)
 def test_resource_failure_is_not_swallowed(self):
  err=subprocess.CalledProcessError(2,['docker','exec','ai-engine','printenv'],stderr='pthread_create failed MOCK-SENSITIVE')
  with patch('process_utils.subprocess.run',side_effect=err):
   with self.assertRaises(subprocess.CalledProcessError):bounded_output(err.cmd,timeout=8)
  diagnostic=subprocess_diagnostic(err);self.assertTrue(diagnostic['pthread_create_failed']);self.assertNotIn('MOCK-SENSITIVE',str(diagnostic))
 def test_hard_timeout_propagates(self):
  with patch('process_utils.subprocess.run',side_effect=subprocess.TimeoutExpired(['docker'],8)):
   with self.assertRaises(subprocess.TimeoutExpired):bounded_output(['docker'],timeout=8)
 def test_bytes_preserved_for_hash_gate(self):
  with patch('process_utils.subprocess.run',return_value=subprocess.CompletedProcess([],0,b'EXACT\n',b'')):
   self.assertEqual(bounded_output(['docker','exec','wazuh-manager','cat','/var/ossec/etc/ossec.conf'],timeout=8),b'EXACT\n')
if __name__=='__main__':unittest.main()
