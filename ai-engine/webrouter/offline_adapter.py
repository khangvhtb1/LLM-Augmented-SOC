"""Offline only. Metadata and labels never enter either request."""
import json
fields={'method':'request.method','uri':'request.target_resource','parameter':'request.parameters','req_header':'request.headers','req_body':'request.body','rsp_status':'response.status_code','rsp_header':'response.headers','rsp_body':'response.body','sip':'network.source_ip','dip':'network.destination_ip','sport':'network.source_port','dport':'network.destination_port','proto':'network.protocol','host':'network.host','xff':'network.xff','rule_name':'detector.rule_name','attack_type':'detector.attack_type','kill_chain_all':'detector.kill_chain_all'}
def adapt(x):
 result={}
 for k,v in x.items():
  if k not in fields or v is None:raise ValueError(k)
  a,b=fields[k].split('.')
  result.setdefault(a,{})[b]=v
 return result
def pair(row):
 src=row['alert']
 p0=row['p0']
 if not p0:raise ValueError('no linked alert')
 if set(p0)-set('alert_id source rule_id rule_description severity timestamp raw_log'.split()):raise ValueError('unexpected metadata')
 if json.loads(p0['raw_log'])!=src:raise ValueError('different evidence')
 return p0,adapt(src)
