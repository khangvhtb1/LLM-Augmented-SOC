"""Offline candidate only. No loader/collector imports this module.

Registry exceptions are root-path, record-scope, source and format bound.
Content is never redacted or coerced by this module. Any issue denies writing.
"""
import hashlib,json,math,re,unicodedata
from dataclasses import dataclass
from dashboard_collector.safety import PATTERNS

HEX=r'[a-fA-F0-9]{32,128}'
UUID=r'[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}'
FORMATS={
 'alert_id':r'[0-9]{10}\.[0-9]+', 'execution_id':UUID, 'case_id':r'~[0-9]+',
 'test_id':r'(?:[SWP][0-9]{2}|K[23]-[BAM])',
 'run_id':r'(?:experiment-[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8}|K23-[a-f0-9]{8}-K[23]-[BAM]-r[123])',
 'receipt':r'(?:docs[\\/]receipts[\\/]experiment-[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8}\.json|evaluations[\\/]SUPP-KB23-[0-9]{8}T[0-9]{6}Z[\\/]K23-[a-f0-9]{8}-K[23]-[BAM]-r[123]\.json)',
 'source_sha256':r'[a-f0-9]{64}', 'prompt_sha256':r'[a-f0-9]{64}',
 'workflow_sha256':r'[a-f0-9]{64}', 'digest':r'(?:sha256:)?[a-f0-9]{64}',
 'syscheck_sha256_before':r'[a-f0-9]{64}', 'syscheck_sha256_after':r'[a-f0-9]{64}',
}
METADATA={
 'soc-llm-alert-view':set(FORMATS)-{'run_id','receipt','test_id','source_sha256','workflow_sha256'},
 'soc-eval-results':{'alert_id','execution_id','case_id','test_id','run_id','receipt','source_sha256'},
}
SECRET_KEYS=re.compile(r'(?i)^(?:authentication|authorization|cookies?|password|passwd|secret|token|api[_-]?key|access[_-]?token|private[_-]?key)$')
TOKEN=re.compile(r'[A-Za-z0-9_+/=-]{32,}')
SENSITIVE_CODE=re.compile(r'(?<![A-Za-z0-9])(?:'+UUID+'|'+HEX+r'|[0-9]{10}\.[0-9]+|~[0-9]{5,})(?![A-Za-z0-9])')

def hash_value(v):return hashlib.sha256(v.encode('utf-8')).hexdigest()

@dataclass(frozen=True)
class Issue:
    path:str
    code:str
    length:int|None=None
    def metadata(self):return {'field_path':self.path,'reason':self.code,'length':self.length}

class Registry:
    def __init__(self):self.entries={}
    def add(self,scope,full_path,value,provenance):
        if not isinstance(value,str) or not value:return
        if not provenance.get('source_sha256') or not provenance.get('basis'):raise ValueError('PROVENANCE_REQUIRED')
        self.entries.setdefault((scope,full_path),{}).setdefault(hash_value(value),[]).append(dict(provenance))
    def contains(self,scope,full_path,value):
        return hash_value(value) in self.entries.get((scope,full_path),{})
    def proof(self,scope,full_path,value):
        return self.entries.get((scope,full_path),{}).get(hash_value(value),[])

def scope_of(d,index):
    kind=d.get('doc_kind','alert');origin=d.get('data_origin')
    identity=d.get('alert_id') if kind=='alert' else d.get('run_id')
    # Do not coerce a list, bool, object or number into an identifier.
    if not all(type(x)is str for x in [index,origin,kind,identity]):return None
    return json.dumps([index,origin,kind,identity],separators=(',',':'))

def content_issues(value,path='$',depth=0):
    """Scan every key/value, including serialized JSON. Never trust inner metadata."""
    if depth>24:return [Issue(path,'DEPTH_LIMIT')]
    if value is None or type(value)is bool:return []
    if type(value)in (int,float):return [] if math.isfinite(value) else [Issue(path,'NONFINITE')]
    if isinstance(value,dict):
        out=[]
        for key,v in value.items():
            if type(key)is not str:out.append(Issue(path,'KEY_TYPE'));continue
            # Paths in reports use a key only if it is a harmless field identifier.
            segment=key if re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,63}',key) else 'key-'+hash_value(key)[:12]
            p=path+'.'+segment
            out.extend(content_issues(key,p+'<key>',depth+1))
            if SECRET_KEYS.fullmatch(key) and v is not None:out.append(Issue(p,'SENSITIVE_KEY'))
            out.extend(content_issues(v,p,depth+1))
        return out
    if isinstance(value,list):
        if len(value)>10000:return [Issue(path,'ARRAY_LIMIT')]
        return [i for n,v in enumerate(value) for i in content_issues(v,path+'['+str(n)+']',depth+1)]
    if type(value)is not str:return [Issue(path,'VALUE_TYPE')]
    if len(value)>1_000_000:return [Issue(path,'STRING_LIMIT',len(value))]
    s=unicodedata.normalize('NFKC',value)
    if any(unicodedata.category(c)in ('Cc','Cf') and c not in '\n\r\t' for c in s):return [Issue(path,'CONTROL_OR_FORMAT_CHARACTER',len(value))]
    if any(re.search(p,s)for p in PATTERNS):return [Issue(path,'EXPLICIT_CREDENTIAL_PATTERN',len(value))]
    if SENSITIVE_CODE.search(s):return [Issue(path,'CODE_IN_UNTRUSTED_CONTENT',len(value))]
    if path=='soc-llm-alert-view.syscheck_path' and value in ('/opt/soc-lab-evidence/MOCK-scenarios/kb3-v5-validation/private-config.conf', '/opt/soc-lab-evidence/MOCK-scenarios/kb3-v5-validation/README.txt', '/opt/soc-lab-evidence/MOCK-scenarios/kb3-v5-validation/application.conf'):return []
    for token in TOKEN.findall(s):
        if len(set(token))>=12:return [Issue(path,'OPAQUE_STRING',len(value))]
    # Decode string-encoded JSON without promoting any of its paths to metadata.
    stripped=s.strip()
    if stripped.startswith(('{','[','"')):
        def unique(pairs):
            obj={}
            for key,item in pairs:
                if key in obj:raise ValueError('DUPLICATE_KEY')
                obj[key]=item
            return obj
        try:decoded=json.loads(stripped,object_pairs_hook=unique)
        except (ValueError,RecursionError):return [Issue(path,'SERIALIZED_JSON_INVALID_OR_DUPLICATE',len(value))]
        if decoded is not None and decoded!=value:return content_issues(decoded,path+'<json>',depth+1)
    elif re.search(r'(?:\\u[0-9a-fA-F]{4}){4,}',s):
        return [Issue(path,'ENCODED_STRING_REVIEW',len(value))]
    return []

def metadata_issues(index,field,value,scope,registry):
    path=index+'.'+field
    if value is None:return []
    if type(value)is not str:return [Issue(path,'METADATA_TYPE')]+content_issues(value,path)
    if field not in METADATA.get(index,set()):return [Issue(path,'METADATA_PATH',len(value))]
    if not re.fullmatch(FORMATS[field],value):return [Issue(path,'METADATA_FORMAT',len(value))]
    if scope is None or not registry.contains(scope,path,value):return [Issue(path,'METADATA_UNVERIFIED',len(value))]
    return []

def document_issues(document,index,registry,properties):
    if index not in METADATA:return [Issue('$','TARGET_INDEX')]
    if type(document)is not dict:return [Issue(index,'DOCUMENT_TYPE')]
    issues=[];scope=scope_of(document,index)
    if scope is None:issues.append(Issue(index,'RECORD_SCOPE'))
    if set(document)!=set(properties):issues.append(Issue(index,'STRICT_FIELD_SET'))
    for field,value in document.items():
        if field not in properties:
            issues.extend(content_issues({field:value},index));continue
        path=index+'.'+field;typ=properties[field]['type']
        if value is None:continue
        # Reserved metadata are scalar strings, even where OpenSearch permits arrays.
        if field in METADATA.get(index,set()):
            issues.extend(metadata_issues(index,field,value,scope,registry));continue
        values=value if isinstance(value,list)else[value]
        for item in values:
            good=(type(item)is bool if typ=='boolean' else type(item)is int if typ in ('integer','long') else type(item)in (int,float) and math.isfinite(item) if typ in ('double','float') else type(item)is str)
            if not good:issues.append(Issue(path,'SCHEMA_TYPE'))
        issues.extend(content_issues(value,path))
    return issues
