"""Pinned Windows inference; no automatic fallback model or verdict."""
import json,urllib.request,threading,asyncio,logging,time
MODEL='soc-qwen35:4b-q4km'
DIGEST='d8b0f5e9760cd1682034f292d7ef72ec46f432149be0df7574bf2d6e92e38c04'
BASE='http://192.0.2.1:11434'
LOCK=threading.Lock()
def api(base,path,body=None,timeout=90):
 req=urllib.request.Request(base+'/api/'+path,None if body is None else json.dumps(body).encode(),{'Content-Type':'application/json'})
 with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req,timeout=timeout) as f:return json.load(f)
def verify(base,model,deadline=None):
 if base.rstrip('/')!=BASE or model!=MODEL:raise RuntimeError('PINNED_ENDPOINT_OR_MODEL_MISMATCH')
 remaining=90 if deadline is None else deadline-time.monotonic()
 if remaining<=0:raise TimeoutError('INFERENCE_DEADLINE')
 tags=api(BASE,'tags',timeout=remaining)['models']
 if not any(x['name']==MODEL and x['digest'].removeprefix('sha256:')==DIGEST and x['details']['quantization_level']=='Q4_K_M' for x in tags):raise RuntimeError('PINNED_DIGEST_MISMATCH')
def generate(base,model,body):
 deadline=time.monotonic()+85
 if not LOCK.acquire(timeout=85):raise TimeoutError('INFERENCE_QUEUE_DEADLINE')
 try:
  verify(base,model,deadline)
  request=dict(body,model=MODEL,think=False)
  remaining=deadline-time.monotonic()
  if remaining<=0:raise TimeoutError('INFERENCE_DEADLINE')
  res=api(BASE,'generate',request,timeout=remaining)
  verify(base,model,deadline)
  if res.get('model')!=MODEL or res.get('done') is not True or res.get('done_reason')!='stop' or not res.get('response'):raise ValueError('INCOMPLETE_MODEL_OUTPUT')
  logging.getLogger(__name__).info('WINDOWS_INFERENCE model=%s digest=%s tokens=%s',MODEL,DIGEST,res.get('eval_count'))
  return res
 finally:LOCK.release()
async def generate_async(base,model,body):
 return await asyncio.to_thread(generate,base,model,body)
