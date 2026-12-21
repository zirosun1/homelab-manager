from __future__ import annotations
import os, sqlite3, time, json
import threading
from functools import wraps
from contextlib import contextmanager
from urllib.parse import urlparse, quote
import httpx
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator, model_validator
from app.docker_adapter import DockerAdapter, DockerAPIError, DockerNotFound
from app.npm_adapter import NPMAdapter, NPMError, NPMNotFound, NPMAuthenticationError, NPMUnavailable, NPMInvalidResponse
from app.adguard_adapter import AdGuardAdapter, AdGuardError, AdGuardAuthenticationError, AdGuardUnavailable, AdGuardInvalidResponse, AdGuardConflict, AdGuardNotFound, AdGuardRateLimited, normalize_record, rewrite_id
from app.correlation import correlate_backend
from app.graph_service import GraphService, GraphEdge, GraphNode, GraphDocument, EdgeType, Confidence, valid_relationship, NODE_TYPES, CONFIDENCE_LEVELS
import uuid

DB_PATH = os.getenv('DATABASE_PATH', '/data/homelab.db')
DOCKER_MODE = os.getenv('DOCKER_MODE', 'mock').lower()
DOCKER_URL = os.getenv('DOCKER_API_URL', 'http://docker-proxy:2375')
DOCKER_ENGINE_ID = os.getenv('DOCKER_ENGINE_ID', 'local')
NPM_MODE = os.getenv('NPM_MODE', 'mock').lower()
ADGUARD_MODE = os.getenv('ADGUARD_MODE', 'mock').lower()
app = FastAPI(title='Homelab Manager', version='0.1.0')
app.state.docker_adapter = DockerAdapter(DOCKER_MODE, DOCKER_URL, engine_id=DOCKER_ENGINE_ID)
app.state.npm_adapter = NPMAdapter(NPM_MODE,os.getenv('NPM_BASE_URL',''),os.getenv('NPM_EMAIL',''),os.getenv('NPM_PASSWORD',''))
app.state.adguard_adapter = AdGuardAdapter(ADGUARD_MODE,os.getenv('ADGUARD_BASE_URL',''),os.getenv('ADGUARD_USERNAME',''),os.getenv('ADGUARD_PASSWORD',''))
ADGUARD_MUTATION_LOCK=threading.RLock()
app.mount('/static', StaticFiles(directory='app/static'), name='static')

@contextmanager
def db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    con = sqlite3.connect(DB_PATH); con.row_factory = sqlite3.Row
    try:
        con.execute('''CREATE TABLE IF NOT EXISTS services (id INTEGER PRIMARY KEY, name TEXT NOT NULL, category TEXT NOT NULL DEFAULT 'Other', url TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', container TEXT NOT NULL DEFAULT '')''')
        con.execute('''CREATE TABLE IF NOT EXISTS npm_service_links (host_id TEXT PRIMARY KEY, service_id INTEGER, container_id TEXT, updated_on TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)''')
        con.execute('''CREATE TABLE IF NOT EXISTS adguard_managed_rewrites (id TEXT PRIMARY KEY, domain TEXT NOT NULL, answer TEXT NOT NULL, UNIQUE(domain,answer))''')
        con.execute('''CREATE TABLE IF NOT EXISTS graph_manual_relationships (id TEXT PRIMARY KEY, source_node TEXT NOT NULL, target_node TEXT NOT NULL, type TEXT NOT NULL, confidence TEXT NOT NULL, evidence TEXT NOT NULL, source_node_snapshot TEXT NOT NULL, target_node_snapshot TEXT NOT NULL, created_on TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_on TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(source_node,target_node,type))''')
        columns={row['name'] for row in con.execute('PRAGMA table_info(graph_manual_relationships)')}
        if 'evidence_source' not in columns:
            con.execute("ALTER TABLE graph_manual_relationships ADD COLUMN evidence_source TEXT NOT NULL DEFAULT 'operator_assertion'")
        # Migrate legacy single-engine IDs and snapshots without changing manual edge IDs.
        engine_id=docker_adapter().engine_id
        def qualify(node_id):
            if node_id=='host:docker-engine':return f'host:docker-engine:{engine_id}'
            if node_id.startswith('docker_container:') and node_id.count(':')==1:return f'docker_container:{engine_id}:{node_id.split(":",1)[1]}'
            if node_id.startswith('docker_network:') and node_id.count(':')==1:return f'docker_network:{engine_id}:{node_id.split(":",1)[1]}'
            return node_id
        for row in con.execute('SELECT id,source_node,target_node,source_node_snapshot,target_node_snapshot FROM graph_manual_relationships').fetchall():
            source=qualify(row['source_node']);target=qualify(row['target_node'])
            snapshots=[]
            for key,node_id in (('source_node_snapshot',source),('target_node_snapshot',target)):
                snapshot=json.loads(row[key]); old_id=snapshot.get('id');snapshot['id']=qualify(old_id or node_id)
                if snapshot['id']!=old_id:
                    snapshot.setdefault('metadata',{})['engine_id']=engine_id
                    snapshot['url']='/api/graph/nodes/'+quote(snapshot['id'],safe='')
                snapshots.append(json.dumps(snapshot))
            if source!=row['source_node'] or target!=row['target_node'] or snapshots[0]!=row['source_node_snapshot'] or snapshots[1]!=row['target_node_snapshot']:
                con.execute('UPDATE graph_manual_relationships SET source_node=?,target_node=?,source_node_snapshot=?,target_node_snapshot=? WHERE id=?',(source,target,*snapshots,row['id']))
        yield con; con.commit()
    finally: con.close()

class ServiceIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    category: str = 'Other'; url: str; description: str = ''; container: str = ''
    @field_validator('url')
    @classmethod
    def valid_http_url(cls, value):
        parsed = urlparse(value)
        if parsed.scheme not in ('http', 'https') or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError('URL must be an HTTP(S) address without embedded credentials')
        return value

def docker_adapter(): return app.state.docker_adapter
def npm_adapter(): return app.state.npm_adapter
def adguard_adapter(): return app.state.adguard_adapter

class DNSRewriteIn(BaseModel):
    domain: str = Field(min_length=1,max_length=253)
    answer: str = Field(min_length=1,max_length=253)
    enabled: bool|None = None
    confirm_unmanaged: bool = False
    @model_validator(mode='after')
    def valid_record(self):
        normalize_record(self.domain,self.answer,self.enabled)
        return self

def adguard_error(exc):
    if isinstance(exc,AdGuardAuthenticationError):return HTTPException(502,'AdGuard authentication failed')
    if isinstance(exc,AdGuardUnavailable):return HTTPException(502,'AdGuard Home is unavailable')
    if isinstance(exc,AdGuardRateLimited):return HTTPException(429,'AdGuard is rate limiting requests; try again shortly')
    if isinstance(exc,AdGuardInvalidResponse):return HTTPException(502,'AdGuard returned an invalid response')
    if isinstance(exc,AdGuardConflict):return HTTPException(409,'AdGuard rewrite conflicts with an existing record')
    if isinstance(exc,AdGuardNotFound):return HTTPException(404,'AdGuard rewrite was not found')
    return HTTPException(502,'AdGuard API error')

def serialize_adguard_mutation(function):
    @wraps(function)
    def serialized(*args,**kwargs):
        with ADGUARD_MUTATION_LOCK:return function(*args,**kwargs)
    return serialized

def reconcile_adguard_state():
    """Read after an uncertain mutation. Never repeats the write request."""
    try:return adguard_adapter().list_rewrites()
    except AdGuardError:raise HTTPException(503,'AdGuard mutation outcome is uncertain; verify the rewrite state before retrying') from None

def perform_adguard_mutation_and_verify(mutation):
    try:mutation()
    except (AdGuardUnavailable,AdGuardInvalidResponse,AdGuardNotFound):return reconcile_adguard_state()
    except AdGuardError as exc:raise adguard_error(exc) from None
    try:return adguard_adapter().list_rewrites()
    except AdGuardError:return reconcile_adguard_state()

def uncertain_mutation_error():
    return HTTPException(502,'AdGuard did not confirm the requested state; verify the rewrite state before retrying')

def is_desired_record(row,record):
    if not row:return False
    if record.get('enabled') is not None and row.get('enabled') is not None and row.get('enabled')!=record['enabled']:return False
    if record.get('enabled') is not None and row.get('enabled') is None:return False
    return row['domain']==record['domain'] and row['answer']==record['answer']

def adguard_rows():
    rows=adguard_adapter().list_rewrites()
    with db() as c: owned={r['id'] for r in c.execute('SELECT id FROM adguard_managed_rewrites')}
    return [{**row,'managed_by_homelab_manager':row['id'] in owned} for row in rows]

class AdGuardInventory:
    def __init__(self,adapter):self.adapter=adapter;self.mode=adapter.mode
    def list_rewrites(self):return adguard_rows()

@app.get('/api/adguard/rewrites')
def get_adguard_rewrites():
    try:return {'mode':adguard_adapter().mode,'rewrites':adguard_rows()}
    except AdGuardError as exc:raise adguard_error(exc) from exc

@app.post('/api/adguard/rewrites',status_code=201)
@serialize_adguard_mutation
def create_adguard_rewrite(payload:DNSRewriteIn):
    item=normalize_record(payload.domain,payload.answer,payload.enabled);rid=rewrite_id(item['domain'],item['answer'])
    try:
        current=adguard_adapter().list_rewrites()
        if any(x['id']==rid or x['domain'].casefold()==item['domain'].casefold() for x in current):raise HTTPException(409,'A rewrite for this domain already exists')
        refreshed=perform_adguard_mutation_and_verify(lambda:adguard_adapter().add(item['domain'],item['answer'],item['enabled']))
        saved=next((x for x in refreshed if x['id']==rid),None)
        if not is_desired_record(saved,item):raise uncertain_mutation_error()
        with db() as c:c.execute('INSERT INTO adguard_managed_rewrites(id,domain,answer) VALUES(?,?,?)',(rid,item['domain'],item['answer']))
        return {**saved,'managed_by_homelab_manager':True}
    except AdGuardError as exc:raise adguard_error(exc) from exc

@app.put('/api/adguard/rewrites/{rewrite_key}')
@serialize_adguard_mutation
def update_adguard_rewrite(rewrite_key:str,payload:DNSRewriteIn):
    item=normalize_record(payload.domain,payload.answer,payload.enabled)
    try:
        current=adguard_adapter().list_rewrites();old=next((x for x in current if x['id']==rewrite_key),None)
        with db() as c:owned=c.execute('SELECT 1 FROM adguard_managed_rewrites WHERE id=?',(rewrite_key,)).fetchone() is not None
        if not old:
            if owned:
                with db() as c:c.execute('DELETE FROM adguard_managed_rewrites WHERE id=?',(rewrite_key,))
            raise HTTPException(404,'AdGuard rewrite was not found; it may have changed outside Homelab Manager')
        if not owned and not payload.confirm_unmanaged:raise HTTPException(409,'Editing an unmanaged record requires confirm_unmanaged=true')
        destination=next((x for x in current if x['domain'].casefold()==item['domain'].casefold() and x['id']!=rewrite_key),None)
        if destination:raise HTTPException(409,'A rewrite for the target domain already exists')
        refreshed=perform_adguard_mutation_and_verify(lambda:adguard_adapter().update(old['domain'],old['answer'],item['domain'],item['answer'],item['enabled']))
        saved=next((x for x in refreshed if x['id']==rewrite_id(item['domain'],item['answer'])),None)
        if not is_desired_record(saved,item):raise uncertain_mutation_error()
        if owned:
            with db() as c:c.execute('UPDATE adguard_managed_rewrites SET id=?,domain=?,answer=? WHERE id=?',(saved['id'],saved['domain'],saved['answer'],rewrite_key))
        return {**saved,'managed_by_homelab_manager':owned}
    except AdGuardError as exc:raise adguard_error(exc) from exc

@app.delete('/api/adguard/rewrites/{rewrite_key}')
@serialize_adguard_mutation
def delete_adguard_rewrite(rewrite_key:str,confirm_unmanaged:bool=False):
    try:
        current=adguard_adapter().list_rewrites();old=next((x for x in current if x['id']==rewrite_key),None)
        with db() as c:owned=c.execute('SELECT 1 FROM adguard_managed_rewrites WHERE id=?',(rewrite_key,)).fetchone() is not None
        if not old:
            if owned:
                with db() as c:c.execute('DELETE FROM adguard_managed_rewrites WHERE id=?',(rewrite_key,))
            raise HTTPException(404,'AdGuard rewrite was not found; it may have changed outside Homelab Manager')
        if not owned and not confirm_unmanaged:raise HTTPException(409,'Deleting an unmanaged record requires confirm_unmanaged=true')
        refreshed=perform_adguard_mutation_and_verify(lambda:adguard_adapter().delete(old['domain'],old['answer']))
        if any(x['id']==rewrite_key for x in refreshed):raise uncertain_mutation_error()
        if owned:
            with db() as c:c.execute('DELETE FROM adguard_managed_rewrites WHERE id=?',(rewrite_key,))
        return {'deleted':True,'managed_by_homelab_manager':owned}
    except AdGuardError as exc:raise adguard_error(exc) from exc

def graph_document():
    with db() as c:
        rows=[dict(r) for r in c.execute('SELECT * FROM graph_manual_relationships')]
    for row in rows:
        row['evidence']=json.loads(row['evidence'])
        row['source_node_snapshot']=json.loads(row['source_node_snapshot'])
        row['target_node_snapshot']=json.loads(row['target_node_snapshot'])
        row['source']='manual';row['manual']=True
    return GraphService(docker_adapter(),npm_adapter(),services,adguard_adapter=AdGuardInventory(adguard_adapter())).build(rows)

class ManualRelationshipIn(BaseModel):
    source_node: str = Field(min_length=1,max_length=512)
    target_node: str = Field(min_length=1,max_length=512)
    type: EdgeType
    confidence: Confidence = 'probable'
    evidence: list[str] = Field(min_length=1,max_length=20)
    @field_validator('evidence')
    @classmethod
    def safe_evidence(cls,values):
        import re
        if any(len(x)>300 or re.search(r'(?i)(password|token|secret|authorization)\s*[:=]',x) for x in values):
            raise ValueError('Evidence contains secret-like data or is too long')
        cleaned=[x.strip() for x in values if x.strip()]
        if not cleaned: raise ValueError('At least one non-empty evidence item is required')
        return cleaned

def manual_edge_payload(row):
    return {'id':row['id'],'source_node':row['source_node'],'target_node':row['target_node'],'type':row['type'],'confidence':row['confidence'],'evidence':json.loads(row['evidence']),'source':'manual','manual':True,'evidence_source':row.get('evidence_source') or 'operator_assertion'}

def npm_error(exc):
    if isinstance(exc,NPMNotFound): return HTTPException(404,'NPM resource was not found')
    if isinstance(exc,NPMAuthenticationError): return HTTPException(401,'NPM authentication failed')
    if isinstance(exc,NPMUnavailable): return HTTPException(502,'NPM is unavailable')
    if isinstance(exc,NPMInvalidResponse): return HTTPException(502,'NPM returned an invalid response')
    return HTTPException(502,'NPM API error')

def certificate_view(cert):
    if not isinstance(cert,dict): return None
    return {k:cert.get(k) for k in ('id','provider','nice_name','domain_names','expires_on') if k in cert}

def host_view(host,certificates):
    certificate=certificate_view(host.get('certificate')) or certificate_view(certificates.get(host.get('certificate_id')))
    ssl_enabled=bool(host.get('certificate_id')) and bool(certificate)
    expires=certificate.get('expires_on') if certificate else None
    ssl_status='no-certificate'
    if expires:
        try:
            from datetime import datetime,timezone
            expiry=datetime.fromisoformat(expires.replace('Z','+00:00'))
            if expiry.tzinfo is None: expiry=expiry.replace(tzinfo=timezone.utc)
            days=(expiry-datetime.now(timezone.utc)).total_seconds()/86400
            ssl_status='expired' if days<=0 else 'expiring' if days<=30 else 'valid'
        except (ValueError,AttributeError): ssl_status='unknown'
    return {'id':host.get('id'),'domain_names':host.get('domain_names') or [],'forward_host':host.get('forward_host'),'forward_port':host.get('forward_port'),'forward_scheme':host.get('forward_scheme'),'enabled':bool(host.get('enabled')),'certificate_id':host.get('certificate_id'),'ssl_enabled':ssl_enabled,'ssl_forced':bool(host.get('ssl_forced')),'certificate':certificate,'certificate_expires_on':expires,'certificate_status':ssl_status}

def correlation_for(host):
    try:
        summaries=docker_adapter().containers(); containers=[]
        for item in summaries:
            try: detail=docker_adapter().container(item.get('Id',''))
            except DockerAPIError: continue
            st=container_view(item)
            net=detail.get('NetworkSettings') or {}
            st['detail']={'networks':{k:{'ip_address':v.get('IPAddress'),'aliases':v.get('Aliases') or []} for k,v in (net.get('Networks') or {}).items()},'ports':net.get('Ports') or {}}
            containers.append(st)
    except DockerAPIError: containers=[]
    all_services=services()
    with db() as c:
        row=c.execute('SELECT service_id,container_id FROM npm_service_links WHERE host_id=?',(str(host.get('id')),)).fetchone()
    return correlate_backend(host,containers,all_services,dict(row) if row else None)

def safe_labels(labels):
    return {k:('[REDACTED]' if any(word in k.lower() for word in ('secret','token','password','credential','api_key','apikey')) else v) for k,v in (labels or {}).items()}

def container_view(x):
    name=(x.get('Names') or [x.get('Name','')])[0].lstrip('/')
    state=x.get('State','unknown')
    result={'id':x.get('Id',''),'short_id':x.get('Id','')[:12],'name':name,'image':x.get('Image',''), 'state':state,'status':x.get('Status',state),'created':x.get('Created'), 'started_at':None,'ports':x.get('Ports') or [],'labels':safe_labels(x.get('Labels')),'networks':list((x.get('NetworkSettings',{}).get('Networks') or {}).keys()),'restart_policy':None}
    try:
        inspect=docker_adapter().container(x.get('Id',''))
        result['created']=inspect.get('Created') or result['created']
        result['started_at']=(inspect.get('State') or {}).get('StartedAt')
        result['restart_policy']=(inspect.get('HostConfig') or {}).get('RestartPolicy',{}).get('Name')
    except DockerAPIError:
        # Keep summary discoverable if detail enrichment fails; the explicit detail route reports the failure.
        pass
    return result

@app.get('/')
def index(): return FileResponse('app/static/index.html')
@app.get('/graph')
def graph_page(): return FileResponse('app/static/index.html')
@app.get('/api/graph')
def get_graph(node_type:str|None=None,state:str|None=None,source:str|None=None,confidence:str|None=None,q:str|None=Query(default=None,max_length=200)):
    try:
        graph=graph_document()
        return GraphService(docker_adapter(),npm_adapter(),services).filtered(graph,node_type,state,source,confidence,q)
    except ValueError as exc: raise HTTPException(422,str(exc)) from exc
@app.get('/api/graph/nodes/{node_id}')
def get_graph_node(node_id:str):
    node=next((x for x in graph_document().nodes if x.id==node_id),None)
    if not node: raise HTTPException(404,'Graph node not found')
    return node
@app.get('/api/graph/edges/{edge_id}')
def get_graph_edge(edge_id:str):
    edge=next((x for x in graph_document().edges if x.id==edge_id),None)
    if not edge: raise HTTPException(404,'Graph edge not found')
    return edge
def validate_manual_nodes(payload,graph):
    lookup={node.id:node for node in graph.nodes}
    source=lookup.get(payload.source_node);target=lookup.get(payload.target_node)
    if not source or not target: raise HTTPException(422,'Relationship endpoints must exist in the current graph')
    if not valid_relationship(source.type,target.type,payload.type): raise HTTPException(422,'Relationship type is not valid for these node types')
    return source,target
@app.get('/api/graph/manual-relationships')
def list_manual_relationships():
    with db() as c: rows=[dict(r) for r in c.execute('SELECT * FROM graph_manual_relationships ORDER BY created_on,id')]
    return [manual_edge_payload(r) for r in rows]
@app.post('/api/graph/manual-relationships',status_code=201)
def create_manual_relationship(payload:ManualRelationshipIn):
    graph=graph_document();source,target=validate_manual_nodes(payload,graph)
    edge_id='manual:'+uuid.uuid4().hex
    try:
        with db() as c:
            c.execute('INSERT INTO graph_manual_relationships(id,source_node,target_node,type,confidence,evidence,source_node_snapshot,target_node_snapshot,evidence_source) VALUES(?,?,?,?,?,?,?,?,?)',(edge_id,payload.source_node,payload.target_node,payload.type,payload.confidence,json.dumps(payload.evidence),source.model_dump_json(),target.model_dump_json(),'operator_assertion'))
    except sqlite3.IntegrityError as exc: raise HTTPException(409,'A relationship with these endpoints and type already exists') from exc
    return GraphEdge(id=edge_id,source_node=payload.source_node,target_node=payload.target_node,type=payload.type,confidence=payload.confidence,evidence=payload.evidence,source='manual',manual=True,evidence_source='operator_assertion')
@app.put('/api/graph/manual-relationships/{edge_id}')
def update_manual_relationship(edge_id:str,payload:ManualRelationshipIn):
    graph=graph_document();source,target=validate_manual_nodes(payload,graph)
    try:
        with db() as c:
            cur=c.execute("UPDATE graph_manual_relationships SET source_node=?,target_node=?,type=?,confidence=?,evidence=?,source_node_snapshot=?,target_node_snapshot=?,evidence_source='operator_assertion',updated_on=CURRENT_TIMESTAMP WHERE id=?",(payload.source_node,payload.target_node,payload.type,payload.confidence,json.dumps(payload.evidence),source.model_dump_json(),target.model_dump_json(),edge_id))
            if not cur.rowcount: raise HTTPException(404,'Manual relationship not found')
    except sqlite3.IntegrityError as exc: raise HTTPException(409,'A relationship with these endpoints and type already exists') from exc
    return GraphEdge(id=edge_id,source_node=payload.source_node,target_node=payload.target_node,type=payload.type,confidence=payload.confidence,evidence=payload.evidence,source='manual',manual=True,evidence_source='operator_assertion')
@app.delete('/api/graph/manual-relationships/{edge_id}')
def delete_manual_relationship(edge_id:str):
    with db() as c:
        cur=c.execute('DELETE FROM graph_manual_relationships WHERE id=?',(edge_id,))
        if not cur.rowcount: raise HTTPException(404,'Manual relationship not found')
    return {'deleted':True}
@app.get('/api/health')
def health(): return {'status':'ok','docker_mode':docker_adapter().mode,'npm_mode':npm_adapter().mode}
@app.get('/api/docker/containers')
def containers():
    try: return [container_view(x) for x in docker_adapter().containers()]
    except DockerAPIError as exc: raise HTTPException(502,'Docker API unavailable') from exc
@app.get('/api/docker/containers/{container_id}')
def container_detail(container_id:str):
    try: x=docker_adapter().container(container_id)
    except DockerNotFound as exc: raise HTTPException(404,'Container not found') from exc
    except DockerAPIError as exc: raise HTTPException(502,'Docker API unavailable') from exc
    st=x.get('State') or {}; net=x.get('NetworkSettings') or {}
    return {'id':x.get('Id'),'name':x.get('Name','').lstrip('/'),'image':(x.get('Config') or {}).get('Image'),'created':x.get('Created'),'started_at':st.get('StartedAt'),'state':st.get('Status'),'status':st.get('Error') or st.get('Status'),'ports':net.get('Ports') or {},'networks':{k:{'ip_address':v.get('IPAddress'),'gateway':v.get('Gateway'),'mac_address':v.get('MacAddress'),'aliases':v.get('Aliases') or []} for k,v in (net.get('Networks') or {}).items()},'labels':safe_labels((x.get('Config') or {}).get('Labels')),'restart_policy':((x.get('HostConfig') or {}).get('RestartPolicy') or {}).get('Name'),'mounts':[{'type':m.get('Type'),'destination':m.get('Destination'),'read_only':not m.get('RW',True)} for m in (x.get('Mounts') or [])]}
@app.get('/api/docker/networks')
def networks():
    try:
        rows=docker_adapter().networks()
        attached={n.get('Name'):[] for n in rows}
        for container in docker_adapter().containers():
            cid=container.get('Id',''); name=(container.get('Names') or [container.get('Name','')])[0].lstrip('/')
            for network_name,details in (container.get('NetworkSettings',{}).get('Networks') or {}).items():
                attached.setdefault(network_name,[]).append({'id':cid,'name':name,'ipv4_address':details.get('IPAddress'),'ipv6_address':details.get('GlobalIPv6Address')})
        result=[]
        for n in rows:
            native=n.get('Containers') or {}
            member_rows=[{'id':k,'name':v.get('Name'),'ipv4_address':v.get('IPv4Address'),'ipv6_address':v.get('IPv6Address')} for k,v in native.items()]
            result.append({'id':n.get('Id'),'name':n.get('Name'),'driver':n.get('Driver'),'scope':n.get('Scope'),'subnets':[{'subnet':c.get('Subnet'),'gateway':c.get('Gateway')} for c in ((n.get('IPAM') or {}).get('Config') or [])],'containers':member_rows or attached.get(n.get('Name'),[])})
        return result
    except DockerAPIError as exc: raise HTTPException(502,'Docker API unavailable') from exc
@app.get('/api/docker/events')
def docker_events():
    def stream():
        # Flush headers immediately so clients can remain connected while Docker is idle.
        yield ': connected\n\n'
        while True:
            try:
                for event in docker_adapter().events():
                    if event.get('type')=='status':
                        yield 'event: proxy-status\ndata: {"status":"connected","retrying":false}\n\n'
                        continue
                    yield 'event: docker\ndata: '+json.dumps(event,separators=(',',':'))+'\n\n'
                # Mock emits a finite fixture and then stays available like an event stream.
                if docker_adapter().mode=='mock':
                    while True: yield ': keepalive\n\n'; time.sleep(15)
            except DockerAPIError:
                yield 'event: proxy-status\ndata: {"status":"disconnected","retrying":true}\n\n'
                time.sleep(2)
    return StreamingResponse(stream(),media_type='text/event-stream',headers={'Cache-Control':'no-cache','X-Accel-Buffering':'no'})
@app.get('/api/services')
def services():
    with db() as c: return [dict(r) for r in c.execute('SELECT * FROM services ORDER BY name')]
@app.post('/api/services')
def create_service(s:ServiceIn):
    with db() as c:
        cur=c.execute('INSERT INTO services(name,category,url,description,container) VALUES(?,?,?,?,?)',(s.name,s.category,s.url,s.description,s.container)); return {'id':cur.lastrowid,**s.model_dump()}
@app.put('/api/services/{sid}')
def update_service(sid:int,s:ServiceIn):
    with db() as c:
        cur=c.execute('UPDATE services SET name=?,category=?,url=?,description=?,container=? WHERE id=?',(s.name,s.category,s.url,s.description,s.container,sid))
        if not cur.rowcount: raise HTTPException(404,'Service not found')
        return {'id':sid,**s.model_dump()}
@app.delete('/api/services/{sid}')
def delete_service(sid:int):
    with db() as c:
        cur=c.execute('DELETE FROM services WHERE id=?',(sid,))
        if not cur.rowcount: raise HTTPException(404,'Service not found')
    return {'deleted':True}
@app.post('/api/health/check')
def health_check():
    results=[]
    for s in services():
        start=time.perf_counter()
        try:
            r=httpx.get(s['url'],timeout=3,follow_redirects=True); ok=r.status_code<500; status=f'HTTP {r.status_code}'
        except Exception: ok=False; status='Unavailable'
        results.append({'id':s['id'],'name':s['name'],'url':s['url'],'ok':ok,'status':status,'latency_ms':round((time.perf_counter()-start)*1000)})
    return results
class NPMLinkIn(BaseModel):
    service_id:int|None=None
    container_id:str|None=None
    @model_validator(mode='after')
    def require_target(self):
        if self.service_id is None and self.container_id is None: raise ValueError('Provide a service or container')
        return self

@app.get('/api/npm/proxy-hosts')
def npm_hosts():
    try:
        certs={x.get('id'):x for x in npm_adapter().certificates()}
        return {'mode':npm_adapter().mode,'proxy_hosts':[host_view(x,certs)|{'correlation':correlation_for(x)} for x in npm_adapter().proxy_hosts()]}
    except NPMError as exc: raise npm_error(exc) from exc

@app.get('/api/npm/proxy-hosts/{host_id}')
def npm_host_detail(host_id:int):
    try:
        host=npm_adapter().proxy_host(host_id)
        certs={x.get('id'):x for x in npm_adapter().certificates()}
        return host_view(host,certs)|{'correlation':correlation_for(host)}
    except NPMError as exc: raise npm_error(exc) from exc

@app.get('/api/npm/redirection-hosts')
def npm_redirection_hosts():
    try:
        return [{'id':x.get('id'),'domain_names':x.get('domain_names') or [],'forward_domain_name':x.get('forward_domain_name'),'forward_scheme':x.get('forward_scheme'),'forward_http_code':x.get('forward_http_code'),'enabled':bool(x.get('enabled')),'certificate_id':x.get('certificate_id')} for x in npm_adapter().redirection_hosts()]
    except NPMError as exc: raise npm_error(exc) from exc

@app.get('/api/npm/dead-hosts')
def npm_dead_hosts():
    try:
        return [{'id':x.get('id'),'domain_names':x.get('domain_names') or [],'enabled':bool(x.get('enabled')),'certificate_id':x.get('certificate_id')} for x in npm_adapter().dead_hosts()]
    except NPMError as exc: raise npm_error(exc) from exc

@app.get('/api/npm/certificates')
def npm_certificates():
    try: return npm_adapter().certificates()
    except NPMError as exc: raise npm_error(exc) from exc

@app.put('/api/npm/proxy-hosts/{host_id}/link')
def save_npm_link(host_id:int,link:NPMLinkIn):
    try: npm_adapter().proxy_host(host_id)
    except NPMError as exc: raise npm_error(exc) from exc
    with db() as c:
        if link.service_id is not None and not c.execute('SELECT 1 FROM services WHERE id=?',(link.service_id,)).fetchone(): raise HTTPException(404,'Service not found')
        if link.container_id:
            try: found=next((x.get('Id') for x in docker_adapter().containers() if x.get('Id')==link.container_id or x.get('Id','').startswith(link.container_id)),None)
            except DockerAPIError as exc: raise HTTPException(502,'Docker API unavailable') from exc
            if not found: raise HTTPException(404,'Container not found')
            link.container_id=found
        c.execute('INSERT INTO npm_service_links(host_id,service_id,container_id,updated_on) VALUES(?,?,?,CURRENT_TIMESTAMP) ON CONFLICT(host_id) DO UPDATE SET service_id=excluded.service_id,container_id=excluded.container_id,updated_on=CURRENT_TIMESTAMP',(str(host_id),link.service_id,link.container_id))
    return {'host_id':host_id,'service_id':link.service_id,'container_id':link.container_id,'saved':True}
