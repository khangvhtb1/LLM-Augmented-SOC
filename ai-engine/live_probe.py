"""Explicit offline replay in the actual AI Engine container; no Shuffle or Case call."""
import json,sys,time,pathlib,hashlib,logging,os
import analyzer,windows_ollama as w
request=json.load(sys.stdin)
assert os.environ['MODEL_NAME']==w.MODEL and os.environ['OLLAMA_HOST']==w.BASE
assert os.environ['AI_TRIAGE_ONLY']=='true' and os.environ['AR_ENABLED']=='false'
root=logging.getLogger();root.setLevel(logging.INFO)
try:
 handler=logging.StreamHandler(open('/proc/1/fd/1','w'));handler.setFormatter(logging.Formatter('SOC_QWEN03_REPLAY %(levelname)s %(message)s'));root.addHandler(handler);sink='container_stdout'
except OSError:sink='exec_only'
fingerprint=hashlib.sha256(pathlib.Path('/app/analyzer.py').read_bytes()+pathlib.Path('/app/windows_ollama.py').read_bytes()+pathlib.Path(__file__).read_bytes()+request['prompt'].encode()).hexdigest()
checkpoint=pathlib.Path('/app/qwen03-live-probe-'+fingerprint+'.json')
def persist(value):
 tmp=checkpoint.with_suffix('.tmp')
 with tmp.open('w') as f:json.dump(value,f);f.flush();os.fsync(f.fileno())
 os.replace(tmp,checkpoint);checkpoint.chmod(0o600)
previous=json.loads(checkpoint.read_bytes()) if checkpoint.exists() else None
metadata={};original=w.generate;original_latency=None;reused=False
def tracked(*args,**kwargs):
 global original_latency,reused
 if previous and previous.get('raw_server'):
  w.verify(w.BASE,w.MODEL);result=previous['raw_server'];original_latency=previous['client_seconds'];reused=True
 else:
  begin=time.monotonic();result=original(*args,**kwargs);original_latency=time.monotonic()-begin
  persist(dict(status='RAW_RECEIVED',raw_server=result,client_seconds=original_latency,request_fingerprint=fingerprint))
 metadata.update({k:result.get(k) for k in ['model','created_at','done_reason','total_duration','load_duration','prompt_eval_count','eval_count']})
 return result
w.generate=tracked
engine=analyzer.AlertAnalyzer();started=time.monotonic();raw=engine._call_triage_schema(request['prompt'],'SOC-QWEN03-OFFLINE-DEFAULT');answer=engine._parse_triage_json(raw)
assert answer['verdict']=='ESCALATE','LIVE_CONTAINER_SQLI_REPLAY_REGRESSION'
receipt=dict(scope='explicit offline replay; no Case or new source event',status='PASS',client_seconds=original_latency,reused=reused,request_fingerprint=fingerprint,model=w.MODEL,digest=w.DIGEST,endpoint=w.BASE,flags={k:os.environ.get(k) for k in ['AI_TRIAGE_ONLY','AR_ENABLED','SOC_RULE_FLOOR_ENABLED']},server=metadata,response=answer,log_sink=sink,code_hashes={n:hashlib.sha256((pathlib.Path('/app')/n).read_bytes()).hexdigest() for n in ['analyzer.py','windows_ollama.py','ssh_runtime.py','spec.json','webrouter/__init__.py']})
persist(dict(status='PASS',raw_server=(previous['raw_server'] if reused else json.loads(checkpoint.read_bytes())['raw_server']),client_seconds=original_latency,receipt=receipt,request_fingerprint=fingerprint))
print(json.dumps(receipt),flush=True)
