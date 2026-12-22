import ast,copy,datetime,hashlib,ipaddress,json,random,re,time
import requests
from shuffle_sdk import AppBase

class TheHiveSocLab(AppBase):
    __version__ = "1.2.7"
    app_name = "TheHive SOC Lab"

    def send_result(self, action_result, headers, stream_path):
        # This SDK echoes resolved authentication parameters in callback.action.
        # Redact a copy for transport; keep the execution callback auth intact.
        payload = copy.deepcopy(action_result)
        secrets = set()
        def collect(value):
            if isinstance(value, dict):
                if str(value.get('name','')).lower() in ('api_key','password','client_secret','access_token'):
                    secret=value.get('value')
                    if isinstance(secret,str) and secret:
                        secrets.add(secret)
                    value['value']=''
                for item in value.values():collect(item)
            elif isinstance(value,list):
                for item in value:collect(item)
        collect(payload)
        def scrub(value):
            if isinstance(value,str):
                for secret in secrets:value=value.replace(secret,'<redacted>')
                return value
            if isinstance(value,dict):return {k:scrub(v) for k,v in value.items()}
            if isinstance(value,list):return [scrub(v) for v in value]
            return value
        payload=scrub(payload)
        capture=getattr(self,'log_capture_string',None)
        if capture is not None and hasattr(capture,'getvalue'):
            clean=scrub(capture.getvalue());capture.seek(0);capture.truncate(0);capture.write(clean)
        return super().send_result(payload,headers,stream_path)

    @staticmethod
    def _headers(api_key):
        return {"Authorization": "Bearer " + str(api_key).strip(), "Accept": "application/json", "Content-Type": "application/json"}

    def _request(self, method, url, api_key, path, body=None):
        # Retry refused connections only: no request reached the service, so
        # replaying a write cannot duplicate an accepted operation.
        for attempt in range(3):
            try:
                response=requests.request(method, str(url).rstrip('/')+path, headers=self._headers(api_key), json=body, timeout=20)
                break
            except requests.exceptions.ConnectTimeout:
                if attempt == 2: raise RuntimeError('THEHIVE_CONNECT_TIMEOUT') from None
            except requests.exceptions.ConnectionError as exc:
                if not any(marker in str(exc) for marker in ('Failed to establish a new connection', 'Connection refused')):
                    raise RuntimeError('THEHIVE_CONNECTION_INTERRUPTED_NO_REPLAY') from None
                if attempt == 2: raise RuntimeError('THEHIVE_CONNECTION_FAILED') from None
            print('THEHIVE_CONNECT_RETRY attempt=%d' % (attempt+1))
            time.sleep(1+attempt)
        if response.status_code >= 400:
            raise RuntimeError("THEHIVE_HTTP_%d" % response.status_code)
        return response.status_code, (response.json() if response.content else None)

    @staticmethod
    def _preview(value):
        # Arbitrary alert text may contain secrets; expose shape only.
        text = str(value or "")
        return ''.join(c if c in '{}[]:,\"\' ' else '*' for c in text[:80])

    def _parse_structured(self, value, parameter):
        if isinstance(value, dict):
            print("INPUT parameter=%s type=dict length=%d preview=%s" % (parameter, len(json.dumps(value)), self._preview(value)))
            return value
        text = str(value or "").strip()
        print("INPUT parameter=%s type=%s length=%d preview=%s" % (parameter, type(value).__name__, len(text), self._preview(text)))
        if not text:
            raise ValueError("EMPTY_PARAMETER:%s" % parameter)
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as json_error:
            try:
                parsed = ast.literal_eval(text)
            except (ValueError, SyntaxError) as literal_error:
                raise ValueError("INVALID_STRUCTURED_PARAMETER:%s:invalid_json_or_literal" % parameter) from None
        if not isinstance(parsed, dict):
            raise ValueError("INVALID_STRUCTURED_PARAMETER:%s:expected_object" % parameter)
        return parsed

    def _find_tag(self, url, api_key, tag):
        query={"query":[{"_name":"listCase"},{"_name":"filter","_eq":{"_field":"tags","_value":tag}},{"_name":"page","from":0,"to":10}],"excludeFields":["description"]}
        _,data=self._request("POST",url,api_key,"/api/v1/query",query)
        return data if isinstance(data,list) else []

    def _related(self, url, api_key, case_id, relation):
        query={"query":[{"_name":"getCase","idOrName":case_id},{"_name":relation},{"_name":"page","from":0,"to":50}]}
        try:
            _,data=self._request("POST",url,api_key,"/api/v1/query",query)
            return data if isinstance(data,list) else []
        except Exception as exc:
            print("THEHIVE_ENRICH_QUERY_FAILED relation=%s error=%s"%(relation,exc))
            return []

    def _enrich_case(self, url, api_key, case_id, alert, create_task=False):
        source=str(alert.get("source") or alert.get("event_type") or "unknown")
        candidates=[]
        for field in ("source_ip","destination_ip","src_ip","dst_ip"):
            value=alert.get(field)
            if value not in (None,""): candidates.append(("ip",str(value)))
        for field,label in (("agent_id","agent"),("file_hash","hash"),("hash","hash"),("user","user"),("username","user")):
            value=alert.get(field)
            if value not in (None,""): candidates.append(("other",label+":"+str(value)))
        unique=[]
        for item in candidates:
            if item not in unique: unique.append(item)
        existing={(str(x.get("dataType")),str(x.get("data"))) for x in self._related(url,api_key,case_id,"observables")}
        for data_type,data in unique:
            if len(existing)>=10: break
            if (data_type,data) in existing: continue
            try:
                self._request("POST",url,api_key,"/api/v1/case/%s/observable"%case_id,{"dataType":data_type,"data":data,"tags":["source:"+source],"tlp":1})
                existing.add((data_type,data))
            except Exception as exc: print("THEHIVE_OBSERVABLE_FAILED type=%s error=%s"%(data_type,exc))
        # Only the creator of a case creates its task. Concurrent correlated
        # deliveries enrich evidence without racing a second task insert.
        if create_task and not any(str(x.get("title"))=="Analyst review" for x in self._related(url,api_key,case_id,"tasks")):
            try: self._request("POST",url,api_key,"/api/v1/case/%s/task"%case_id,{"title":"Analyst review","group":"SOC-Lab"})
            except Exception as exc: print("THEHIVE_TASK_FAILED error=%s"%exc)

    @staticmethod
    def _case_id(case):
        return case.get('_id') or case.get('id')

    def _comment_once(self, url, api_key, cid, message):
        comments = self._strict_related(url, api_key, cid, 'comments')
        if any(x.get('message') == message for x in comments):
            return
        self._request('POST', url, api_key, '/api/v1/case/%s/comment' % cid,
                      {'message': message, 'external': False})

    def _strict_related(self, url, api_key, cid, relation):
        query={'query':[{'_name':'getCase','idOrName':cid},{'_name':relation},{'_name':'page','from':0,'to':100}]}
        _, rows = self._request('POST',url,api_key,'/api/v1/query',query)
        if not isinstance(rows,list):
            raise RuntimeError('RECONCILE_RELATION_INVALID')
        return rows

    def _reconcile(self, url, api_key, merge_tag, current_id, alert_id):
        # Eventual repair, not an atomic unique constraint. All contenders use
        # the same immutable (creation time, ID) order; never delete case data.
        canonical_id = current_id
        for attempt in range(3):
            time.sleep(0.5 + random.uniform(0.1, 0.5))
            cases = sorted(self._find_tag(url, api_key, merge_tag),
                           key=lambda x: (x.get('_createdAt', 0), str(self._case_id(x))))
            if not cases:
                raise RuntimeError('RECONCILE_CASE_NOT_VISIBLE')
            canonical_id = self._case_id(cases[0])
            for extra in cases[1:]:
                extra_id = self._case_id(extra)
                # Re-read even previously closed extras: a concurrent writer
                # may have appended evidence after another contender closed it.
                existing = {(x.get('dataType'), str(x.get('data'))) for x in
                            self._strict_related(url, api_key, canonical_id, 'observables')}
                for observable in self._strict_related(url, api_key, extra_id, 'observables'):
                    pair = (observable.get('dataType'), str(observable.get('data')))
                    if pair in existing or len(existing) >= 10:
                        continue
                    body = {k: observable[k] for k in ('dataType', 'data', 'tags', 'tlp', 'ioc', 'sighted') if k in observable}
                    try:
                        self._request('POST', url, api_key, '/api/v1/case/%s/observable' % canonical_id, body)
                        existing.add(pair)
                    except Exception:
                        # An identical concurrent insert may already exist.
                        fresh = {(x.get('dataType'), str(x.get('data'))) for x in
                                 self._strict_related(url, api_key, canonical_id, 'observables')}
                        if pair not in fresh:
                            raise RuntimeError('RECONCILE_OBSERVABLE_COPY_FAILED') from None
                for comment in self._strict_related(url, api_key, extra_id, 'comments'):
                    message = comment.get('message')
                    if message:
                        self._comment_once(url, api_key, canonical_id, message)
                note = 'Duplicate case %s reconciled into %s; original data retained.' % (extra_id, canonical_id)
                self._comment_once(url, api_key, canonical_id, note)
                self._comment_once(url, api_key, extra_id, note)
                self._request('PATCH', url, api_key, '/api/v1/case/%s' % extra_id, {'status': 'Duplicated'})
            self._comment_once(url, api_key, canonical_id, 'Wazuh alert %s recorded.' % alert_id)
        return canonical_id

    def ensure_case(self, url, api_key, alert_json, severity_threshold):
        alert=self._parse_structured(alert_json, "alert_json")
        required=("alert_id","rule_id","level","agent_id","timestamp","event_type")
        missing=[x for x in required if alert.get(x) in (None,"")]
        if missing:return {"success":False,"error":"MISSING_FIELDS","fields":missing}
        level=int(alert["level"]);threshold=int(severity_threshold)
        if level<threshold:return {"success":True,"case_required":False,"reason":"BELOW_WAZUH_SEVERITY_THRESHOLD","alert_id":str(alert["alert_id"])}
        alert_id=str(alert["alert_id"]);src=alert.get("source_ip")
        if src not in (None,""):
            try:src=str(ipaddress.ip_address(src))
            except ValueError:return {"success":False,"error":"INVALID_SOURCE_IP"}
        exact_tag="wazuh-alert:"+alert_id
        timestamp=re.sub(r'([+-][0-9]{2})([0-9]{2})$',r'\1:\2',str(alert['timestamp']))
        dt=datetime.datetime.fromisoformat(timestamp.replace("Z","+00:00"));bucket=int(dt.timestamp())//900
        merge_raw="%s|%s|%s|%s"%(alert["rule_id"],alert["agent_id"],src or "null",bucket)
        merge_tag="wazuh-merge:"+hashlib.sha256(merge_raw.encode()).hexdigest()[:24]
        time.sleep(random.uniform(0.1, 0.5))
        exact=self._find_tag(url,api_key,exact_tag)
        if exact:
            cid=exact[0].get("_id") or exact[0].get("id")
            self._request("POST",url,api_key,"/api/v1/case/%s/comment"%cid,{"message":"Duplicate delivery ignored for Wazuh alert %s."%alert_id,"external":False})
            self._enrich_case(url,api_key,cid,alert)
            cid=self._reconcile(url,api_key,merge_tag,cid,alert_id)
            return {"success":True,"case_required":True,"created":False,"dedup":"exact_alert_id","case_id":cid,"alert_id":alert_id}
        merged=self._find_tag(url,api_key,merge_tag)
        if merged:
            merged.sort(key=lambda x:(x.get('_createdAt',0),str(self._case_id(x))))
            cid=self._case_id(merged[0])
            self._request("POST",url,api_key,"/api/v1/case/%s/comment"%cid,{"message":"Correlated Wazuh alert %s in the same 15-minute rule/agent/source window."%alert_id,"external":False})
            self._enrich_case(url,api_key,cid,alert)
            cid=self._reconcile(url,api_key,merge_tag,cid,alert_id)
            return {"success":True,"case_required":True,"created":False,"dedup":"aggregate_15m","case_id":cid,"alert_id":alert_id}
        source=str(alert.get("source") or alert["event_type"]);severity=max(1,min(4,1+(level>=7)+(level>=10)+(level>=13)))
        title="[Wazuh %s] %s"%(alert_id,str(alert.get("rule_description") or alert["event_type"])[:350])
        description="Case created before AI analysis.\n\nAlert ID: %s\nRule: %s / level %s\nAgent: %s\nTimestamp: %s\nSource IP: %s\nEvent type: %s"%(alert_id,alert["rule_id"],level,alert["agent_id"],alert["timestamp"],src or "unknown",alert["event_type"])
        body={"title":title,"description":description,"severity":severity,"tlp":1,"pap":1,"tags":[exact_tag,merge_tag,"source:"+source],"flag":False,"customFields":{"wazuh-alert-id":alert_id,"ai-recommended-action":"pending","ai-confidence":0.0,"ai-status":"pending","unverified-claims":"[]"}}
        _,case=self._request("POST",url,api_key,"/api/v1/case",body);cid=case.get("_id") or case.get("id")
        self._enrich_case(url,api_key,cid,alert,create_task=True)
        self._comment_once(url,api_key,cid,'Wazuh alert %s recorded.' % alert_id)
        cid=self._reconcile(url,api_key,merge_tag,cid,alert_id)
        return {"success":True,"case_required":True,"created":True,"dedup":"new","case_id":cid,"alert_id":alert_id,"ai_status":"pending"}

    def apply_ai_result(self, url, api_key, case_id, ai_json):
        ai=self._parse_structured(ai_json, "ai_json")
        required=("verdict","confidence","recommended_action","evidence","uncertain_fields")
        missing=[x for x in required if x not in ai]
        if missing:return {"success":False,"error":"AI_SCHEMA_INVALID","fields":missing}
        action=ai["recommended_action"]
        if action not in ("monitor","investigate","block_ip","none"):return {"success":False,"error":"AI_ACTION_INVALID"}
        conflicts=ai.get("fact_conflicts") or [];grounding="unverified" if conflicts else "verified"
        patch={"customFields":{"ai-recommended-action":action,"ai-confidence":float(ai["confidence"]),"ai-status":"done","unverified-claims":json.dumps(conflicts,separators=(',',':'))[:4000]}}
        self._request("PATCH",url,api_key,"/api/v1/case/%s"%case_id,patch)
        message="AI mock completed. verdict=%s action=%s confidence=%s grounding=%s. No response action executed."%(ai["verdict"],action,ai["confidence"],grounding)
        self._request("POST",url,api_key,"/api/v1/case/%s/comment"%case_id,{"message":message,"external":False})
        return {"success":True,"case_id":case_id,"ai_status":"done","grounding":grounding,"active_response":False}

    def finalize_case(self, url, api_key, update_json):
        # This node must run unconditionally after the AI branches join.
        # Worker-generated SKIPPED results bypass send_result redaction.
        update=self._parse_structured(update_json, "update_json")
        cid=str(update.get('case_id') or '').strip()
        required=update.get('case_required')
        if not isinstance(required,bool):
            return {'success':False,'error':'CASE_REQUIRED_MUST_BE_BOOLEAN','active_response':False}
        state=update.get('ai_state')
        if not cid:
            return {'success':not required,'case_required':required,'case_review_required':required,'reason':'CASE_MISSING' if required else 'CASE_NOT_REQUIRED','ai_status':'skipped' if not required and state in ('excluded','skipped') else None,'active_response':False}
        if state=='accepted':
            result=self.apply_ai_result(url,api_key,cid,update.get('ai_json') or {})
        elif state=='error':
            result=self.mark_ai_failed(url,api_key,cid,'AI_TRANSPORT_OR_SCHEMA_FAILED')
        elif state in ('excluded','skipped'):
            self._request('PATCH',url,api_key,'/api/v1/case/%s'%cid,{'customFields':{'ai-status':'skipped'}})
            self._comment_once(url,api_key,cid,'AI skipped by workflow source filter; analyst review remains required.')
            result={'success':True,'case_id':cid,'ai_status':'skipped','reason':'AI_FILTER_EXCLUDED','active_response':False}
        else:
            result={'success':False,'case_id':cid,'error':'AI_STATE_INVALID','case_review_required':True,'active_response':False}
        result['case_required']=required
        return result

    def mark_ai_failed(self, url, api_key, case_id, error_code="AI_MOCK_FAILURE"):
        self._request("PATCH",url,api_key,"/api/v1/case/%s"%case_id,{"customFields":{"ai-status":"failed"}})
        self._request("POST",url,api_key,"/api/v1/case/%s/comment"%case_id,{"message":"AI failed - manual triage (%s)."%str(error_code)[:120],"external":False})
        return {"success":True,"case_id":case_id,"ai_status":"failed","active_response":False}

if __name__ == "__main__":
    TheHiveSocLab.run()
