import unittest
from source_projection import components,prepare_source
class Tests(unittest.TestCase):
 def test_path_components(self):self.assertEqual(components('/opt/soc-lab-evidence/MOCK-COMPLETE-01.txt'),['opt','soc-lab-evidence','MOCK-COMPLETE-01.txt'])
 def test_control_traversal(self):
  for v in ['/x/../secret','/x\n','relative']:self.assertIsNone(components(v))
 def test_sensitive_component_still_withheld(self):self.assertEqual(components('/opt/token=samplevalue')[-1],'[withheld]')
 def test_raw_audit_binding(self):
  a={'location':'/var/log/audit/audit.log','data':{'audit':{'exe':'/usr/bin/python3'}},'full_log':'type=SYSCALL msg=audit(1797335580.069:533): arch=c000003e exe="/usr/bin/python3.12" key="soc_lab_change"'}
  d=prepare_source(a);self.assertNotIn('full_log',d);self.assertEqual(d['data']['audit']['source_executable'],'/usr/bin/python3.12')
 def test_unrelated_raw_text_not_promoted(self):
  d=prepare_source({'location':'/var/log/audit/audit.log','data':{'audit':{}},'full_log':'exe="/usr/bin/fake"'});self.assertNotIn('source_executable',d['data']['audit'])
if __name__=='__main__':unittest.main()
