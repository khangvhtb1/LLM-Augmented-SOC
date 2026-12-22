import argparse,csv,hashlib,io,json,math,statistics,time,urllib.request,zipfile,re
from collections import Counter
from pathlib import Path
P=Path(__file__).resolve().parent
DIG='d8b0f5e9760cd1682034f292d7ef72ec46f432149be0df7574bf2d6e92e38c04'
def sha(b):return hashlib.sha256(b).hexdigest()
def enc(v):return json.dumps(v,ensure_ascii=False).encode()
from urllib.parse import unquote
def context(a):
 def headers(side):
  kept=[]
  for line in (a[side+'_header'] or '').splitlines():
   name,sep,value=line.partition(':')
   if sep and name.lower() in ('user-agent','content-type','referer','server','location','content-disposition','origin','x-powered-by','dav','content-encoding','range','soapaction'):
    kept.append(line)
  return kept
 q={'method':a['method'],'host':a['host'],'uri':a['uri'],'parameter':a['parameter'],'headers':headers('req'),'body':a['req_body']}
 for key in ('uri','parameter'):
  value=q[key] or ''
  decoded=unquote(value,errors='replace')
  if decoded!=value and len(decoded)<=240 and '\ufffd' not in decoded:q[key+'_decoded_once']=decoded
 s={'status':a['rsp_status'],'headers':headers('rsp'),'body':a['rsp_body']}
 return {k:{key:v for key,v in obj.items() if v not in (None,'',[])} for k,obj in [('request',q),('response',s)]}
def request(a,source='live'):
 t=json.loads((P/'template.json').read_bytes())
 p=dict(source=source,**context(a))
 return enc(dict(t,prompt=json.dumps(p,ensure_ascii=False,separators=(',',':'))))
def catalog(path):
 b=Path(path).read_bytes()
 if sha(b)!='33f95305d1c42f8e615e4f94066119570859dee7eb086dff7c2273536c932ea3':raise ValueError('dataset')
 data=json.loads(b)
 out={}
 for k,h in json.loads((P/'ids.json').read_bytes()).items():
  v=request(data[int(k[4:])],'SecAlertBench')
  if sha(v)!=h:raise ValueError(k)
  out[k]=v
 return out
def resolve(event,run,cache):
 import re
 if not re.fullmatch('[a-f0-9]{32}',run):raise ValueError('run')
 k=event['sample']
 if event!={'source':'kb2_web_f_replay','run':run,'sample':k,'digest':sha(cache[k])}:raise ValueError('marker')
 return cache[k]
if __name__=='__main__':
 import sys
 print('Verified',len(catalog(sys.argv[1])))
