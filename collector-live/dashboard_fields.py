"""Dashboard-only extraction. No AI inputs, rules or classification changes."""
import ipaddress, json, re, urllib.parse

EXTRA_FIELDS={'audit_pid':'long','audit_ppid':'long','audit_uid':'long','audit_auid':'long','audit_serial':'keyword','audit_result':'keyword','normalization_conflicts':'keyword','source_signature_severity':'integer'}
SOURCE_FIELDS=['data.src_ip','data.dest_ip','data.src_port','data.dest_port','data.audit.ppid','data.audit.uid','data.audit.auid','data.audit.id','data.audit.success','syscheck.uid_after','syscheck.gid_after','syscheck.perm_after','syscheck.size_after']

def integer(v):
    if isinstance(v,bool):return None
    try:return int(v)if str(v).isdigit()else None
    except (ValueError,TypeError):return None

def address(v):
    try:return str(ipaddress.ip_address(v))if isinstance(v,str)else None
    except ValueError:return None

def url(v):
    if not isinstance(v,str) or len(v)>2048 or re.search(r'[\x00-\x20]',v):return None
    try:
        p=urllib.parse.urlsplit(v)
        if p.username or p.password or p.scheme or p.netloc:return None
        if not p.path.startswith('/') or re.search(r'[\x00-\x20\\<>]',p.path):return None
        # Query/fragment may contain identifiers or credentials; retain route only.
        return p.path
    except ValueError:return None

def enhance(document, alert):
    d=document.copy();data=alert.get('data')or{};audit=data.get('audit')or{};sc=alert.get('syscheck')or{};conflicts=[]
    for field,keys in [('src_ip',['srcip','src_ip']),('dst_ip',['dstip','dest_ip'])]:
        values={address(data[k])for k in keys if data.get(k)is not None};values.discard(None)
        d[field]=next(iter(values))if len(values)==1 else None
        if len(values)>1:conflicts.append(field+'_ALIAS_CONFLICT')
    for field,keys in [('src_port',['srcport','src_port']),('dst_port',['dstport','dest_port'])]:
        values={integer(data.get(k))for k in keys};values={v for v in values if v is not None and 0<=v<=65535}
        d[field]=next(iter(values))if len(values)==1 else None
        if len(values)>1:conflicts.append(field+'_ALIAS_CONFLICT')
    protocol=data.get('proto')or data.get('protocol');d['protocol']=protocol if isinstance(protocol,str)else d.get('protocol')
    if alert.get('location')=='/home/lab/soc-lab-web/access.log':
        method=data.get('http_method')or data.get('protocol');d['http_method']=method if method in ['GET','HEAD','POST','PUT','PATCH','DELETE','OPTIONS']else None
        status=integer(data.get('status')or data.get('id'));d['http_status']=status if status is not None and 100<=status<=599 else None
        d['http_url']=url(data.get('url'))
    for target,key in [('audit_pid','pid'),('audit_ppid','ppid'),('audit_uid','uid'),('audit_auid','auid')]:d[target]=integer(audit.get(key))
    serial=audit.get('id');d['audit_serial']=str(serial)if serial is not None and re.fullmatch(r'[0-9:.()\-]{1,80}',str(serial))else None
    result=audit.get('success');d['audit_result']=str(result)if result in ['yes','no','success','failed','0','1']else None
    d['process']=str(d['audit_pid'])if d.get('audit_pid')is not None else d.get('process')
    d['user_id']=str(d['audit_uid'])if d.get('audit_uid')is not None else d.get('user_id')
    if sc:
        d['file_owner']=str(sc['uid_after'])if sc.get('uid_after')is not None else d.get('file_owner')
        d['file_permission']=str(sc['perm_after'])if sc.get('perm_after')is not None else d.get('file_permission')
    severity=integer((data.get('alert')or{}).get('severity'));d['source_signature_severity']=severity if severity is not None else None
    d['normalization_conflicts']=conflicts or None
    d['syscheck_path_components']=sc.get('path_components')
    d['audit_file_components']=(audit.get('file')or{}).get('components')
    d['audit_source_executable']=audit.get('source_executable')
    d['audit_source_serial']=audit.get('source_serial')
    d['audit_executable_conflict']=(audit['exe']!=audit['source_executable'])if audit.get('exe')and audit.get('source_executable')else None
    provenance=json.loads(d.get('field_provenance')or'{}');provenance['dashboard_normalization']='v2 typed aliases; conflicting aliases withheld; HTTP query removed; missing source stays null';d['field_provenance']=json.dumps(provenance)
    return d
