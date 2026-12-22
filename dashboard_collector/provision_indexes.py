"""Run only with designated soc-triage writer. Never touches source indices."""
import json,sys
from pathlib import Path
from indexer_transport import call
c=json.loads(Path(sys.argv[1]).read_text());root=Path(__file__).resolve().parent
for name,body in [('soc-triage-observations',json.loads((root/'mapping.json').read_text())),('soc-triage-health',{'settings':{'number_of_shards':1,'number_of_replicas':0},'mappings':{'dynamic':False,'properties':{'timestamp':{'type':'date'},'started_at':{'type':'date'},'finished_at':{'type':'date'},'documents':{'type':'long'},'pending':{'type':'long'},'source_health':{'properties':{k:{'type':'keyword'} for k in ['wazuh','shuffle','thehive']}}}}})]:
 assert name.startswith('soc-triage-')
 # Existing mappings are not silently overwritten; HTTP conflict must be reviewed.
 call(c,c['initializer_user'],c['initializer_password'],'/'+name,'PUT',body);print(name+': created')
