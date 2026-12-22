import unittest
from dashboard_fields import enhance,url
class Tests(unittest.TestCase):
 def test_suricata_aliases(self):
  d=enhance({}, {'data':{'src_ip':'192.0.2.10','dest_ip':'192.0.2.20','proto':'ICMP'}})
  self.assertEqual(d['src_ip'],'192.0.2.10');self.assertIsNone(d['src_port'])
 def test_conflict(self):
  d=enhance({}, {'data':{'srcip':'192.0.2.11','src_ip':'192.0.2.10'}});self.assertIsNone(d['src_ip']);self.assertTrue(d['normalization_conflicts'])
 def test_web(self):
  d=enhance({}, {'location':'/home/lab/soc-lab-web/access.log','data':{'protocol':'GET','id':'404','url':'/safe?token=SECRET'}});self.assertEqual((d['http_method'],d['http_status'],d['http_url']),('GET',404,'/safe'))
 def test_url_denials(self):
  for v in ['https://user:pass@host/path','//host/path','/x\nfoo','/x<script>']:self.assertIsNone(url(v))
 def test_audit(self):
  d=enhance({}, {'data':{'audit':{'pid':'12','uid':'0','auid':'1000','success':'yes','id':'1797335580.069:533'}}});self.assertEqual(d['audit_pid'],12);self.assertEqual(d['audit_uid'],0);self.assertEqual(d['audit_result'],'yes')
 def test_absence_is_null(self):
  d=enhance({},{});self.assertIsNone(d['audit_pid']);self.assertIsNone(d['http_status']if'http_status'in d else None)
if __name__=='__main__':unittest.main()
