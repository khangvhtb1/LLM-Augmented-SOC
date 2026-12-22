"""Allowlist/schema and fail-closed secret guard; never reads secret files."""
import json,re,math,hashlib
class Blocked(Exception):
 def __init__(self,code):self.code=code;super().__init__(code)
KEY_TYPES={**{k:'keyword' for k in ['doc_kind','alert_id','execution_id','workflow_id','source','agent_id','rule_id','mitre_tactic','decoder','wazuh_index','case_id','execution_status','ai_status','ai_evidence','ai_source','llm_raw_verdict','raw_verdict_provenance','final_verdict','rule_tags','ai_model','ai_node_status','ai_response_node','finalizer_ai_status','ground_truth_label','label_provenance','coverage','source_wazuh_status','source_shuffle_status','source_thehive_status']},**{k:'date' for k in ['timestamp','synced_at','case_checked_at','last_success_at']},**{k:'integer' for k in ['level','rule_floor_level','shuffle_returned','shuffle_known_pending','shuffle_total']},**{k:'boolean' for k in ['triage_only','finalizer_success','ensure_case_success','case_exists','historical','write_halted']},**{k:'double' for k in ['ai_engine_processing_ms','alert_to_case_node_s','alert_to_ai_response_s','execution_started_at','execution_completed_at','case_node_completed_at','ai_response_node_completed_at','cycle_duration_s']}}
PATTERNS=[r'-----BEGIN [^-]*PRIVATE KEY-----',r'(?i)\b(?:Bearer|Basic)\s+\S+',r'eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+',r'(?i)(?:password|passwd|api[_-]?key|token|secret|authorization)\s*[:=]\s*[^\s,;]+',r'(?i)https?://[^\s/:@]+:[^\s/@]+@',r'(?i)[?&](?:key|token|password|secret|auth)=',r'(?i)/(?:api/v\d+/hooks|webhooks?)/[\w-]{8,}',r'(?i)\b(?:sk-|ghp_|xox[baprs]-)[A-Za-z0-9_-]{12,}']
def scan(v):
 if isinstance(v,dict):
  for k,x in v.items():
   if re.search(r'(?i)^(?:authentication|authorization|headers?|cookies?|parameters|workflow|response|full_log|password|secret|token|api_key)$',k):raise Blocked('SECRET_FIELD')
   scan(x)
 elif isinstance(v,list):
  if len(v)>64:raise Blocked('LIST_LIMIT')
  for x in v:scan(x)
 elif isinstance(v,str):
  if any(re.search(p,v) for p in PATTERNS):raise Blocked('SECRET_SUSPECTED')
  for t in re.findall(r'[A-Za-z0-9_+/=-]{32,}',v):
   if not re.fullmatch(r'[a-fA-F0-9]{32,128}',t) and not re.fullmatch(r'[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}',t) and len(set(t))>=16 and not re.fullmatch(r'[a-z_]+',t):raise Blocked('OPAQUE_TOKEN_SUSPECTED')
def text(v,limit=160):
 if not isinstance(v,str):return None
 scan(v)
 return v[:limit] if re.fullmatch(r'[\w .,:/@+~*()\[\];=-]*',v,re.UNICODE) else None
def identifier(v):
 if not isinstance(v,str) or not v or len(v)>160:raise Blocked('INVALID_ID')
 scan(v)
 if not re.fullmatch(r'[\w.:-]+',v):raise Blocked('INVALID_ID')
 return v
def uid(*p):return hashlib.sha256(json.dumps(p,separators=(',',':')).encode()).hexdigest()
def document_id(d):
 if d['doc_kind']=='alert':return uid('alert',identifier(d['alert_id']))
 if d['doc_kind']=='execution':return uid('execution',identifier(d['alert_id']),identifier(d['execution_id']))
 if d['doc_kind']=='health':return uid('health','collector-v2')
 raise Blocked('DOC_KIND')
def validate(d):
 scan(d)
 if d.get('ground_truth_label') is not None or d.get('label_provenance') is not None:raise Blocked('LABEL_JOIN_NOT_CONFIGURED')
 if set(d)-set(KEY_TYPES):raise Blocked('NON_ALLOWLIST_FIELD')
 for k,v in d.items():
  if v is None:continue
  typ=KEY_TYPES[k]
  if isinstance(v,list):
   if k not in ['mitre_tactic','rule_tags'] or any(not isinstance(x,str) or len(x)>160 for x in v):raise Blocked('TYPE_ERROR')
  elif typ=='boolean':
   if type(v) is not bool:raise Blocked('TYPE_ERROR')
  elif typ in ['integer','double']:
   if type(v) not in (int,float) or not math.isfinite(v) or (typ=='integer' and type(v) is not int):raise Blocked('TYPE_ERROR')
  elif not isinstance(v,str) or len(v)>160:raise Blocked('TEXT_LIMIT')
  elif any(ch in v for ch in '<>&\"'):raise Blocked('UNSAFE_TEXT')
 if len(json.dumps(d).encode())>16384:raise Blocked('DOCUMENT_LIMIT')
 document_id(d);return d
