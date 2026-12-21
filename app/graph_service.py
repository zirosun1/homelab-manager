"""Deterministic infrastructure graph built over existing Docker/NPM adapters."""
from __future__ import annotations
import hashlib
import ipaddress
import json
import re
from datetime import datetime, timezone
from typing import Literal
from urllib.parse import quote, urlparse
from pydantic import BaseModel, Field
from app.docker_adapter import DockerAPIError
from app.npm_adapter import NPMAuthenticationError, NPMError, NPMUnavailable
from app.adguard_adapter import AdGuardError, AdGuardAuthenticationError, AdGuardUnavailable, AdGuardInvalidResponse, rewrite_id

NodeType=Literal['host','docker_container','docker_network','service','npm_proxy_host','npm_redirection_host','npm_dead_host','domain','dns_server','dns_rewrite','dns_endpoint']
EdgeType=Literal['runs_on','connected_to','routes_to','exposes','belongs_to','depends_on','resolves_to','resolves_domain','managed_by']
Confidence=Literal['confirmed','probable','weak','unknown']

class GraphNode(BaseModel):
    id:str
    type:NodeType
    name:str
    state:str
    source:str
    metadata:dict=Field(default_factory=dict)
    url:str

class GraphEdge(BaseModel):
    id:str
    source_node:str
    target_node:str
    type:EdgeType
    confidence:Confidence
    evidence:list[str]=Field(default_factory=list)
    source:str
    manual:bool=False
    evidence_source:str='unknown'

class GraphSource(BaseModel):
    id:str
    status:Literal['available','partial','unavailable']
    error:str|None=None

class GraphDocument(BaseModel):
    nodes:list[GraphNode]
    edges:list[GraphEdge]
    sources:list[GraphSource]
    generated_at:str

NODE_TYPES={'host','docker_container','docker_network','service','npm_proxy_host','npm_redirection_host','npm_dead_host','domain','dns_server','dns_rewrite','dns_endpoint'}
EDGE_TYPES={'runs_on','connected_to','routes_to','exposes','belongs_to','depends_on','resolves_to','resolves_domain','managed_by'}
CONFIDENCE_LEVELS={'confirmed','probable','weak','unknown'}
RELATIONSHIP_RULES={
 'runs_on':({'docker_container'},{'host'}),
 'connected_to':({'docker_container'},{'docker_network'}),
 'routes_to':({'npm_proxy_host'},{'docker_container','service','domain'}),
 'exposes':({'npm_proxy_host','npm_redirection_host','npm_dead_host','service'},{'domain'}),
 'belongs_to':({'service'},{'docker_container'}),
 'depends_on':({'service'},{'service','docker_container','docker_network'}),
 'resolves_to':({'dns_rewrite','dns_endpoint'},{'dns_endpoint','dns_rewrite','domain','service','docker_container'}),
 'resolves_domain':({'dns_rewrite'},{'domain'}),
 'managed_by':({'dns_rewrite'},{'dns_server'}),
}

def valid_relationship(source_type:str,target_type:str,edge_type:str)->bool:
    allowed=RELATIONSHIP_RULES.get(edge_type)
    return bool(allowed and source_type in allowed[0] and target_type in allowed[1])

def stable_edge_id(source_node:str,edge_type:str,target_node:str)->str:
    raw=f'{source_node}\0{edge_type}\0{target_node}'.encode()
    return 'auto:'+hashlib.sha256(raw).hexdigest()[:20]

def safe_url_host(url:str):
    try:
        parsed=urlparse(url)
        host=(parsed.hostname or '').lower().rstrip('.')
        if not host:return None
        port=parsed.port
        scheme=parsed.scheme if parsed.scheme in {'http','https'} else None
        # Never retain URL credentials, path, query, or fragment in graph metadata.
        authority=f'[{host}]' if ':' in host else host
        if port:authority+=f':{port}'
        return {'host':host,'port':port,'scheme':scheme,'display':f'{scheme+":" if scheme else ""}{authority}'}
    except ValueError:return None

def domain_candidate(value):
    text=(value or '').strip()
    parsed=urlparse(text if '://' in text else '//'+text)
    host=(parsed.hostname or '').lower().rstrip('.')
    if not host or host=='localhost':return None
    try:ipaddress.ip_address(host);return None
    except ValueError:return host

def safe_backend_host(value):
    text=str(value or '').strip()
    if not text:return None
    if '@' in text or '://' in text or any(c in text for c in '/?#'):
        parsed=safe_url_host(text if '://' in text else '//'+text)
        return parsed.get('host') if parsed else None
    if any(not (c.isalnum() or c in '.-:_[]') for c in text):return None
    return text.lower().rstrip('.')

def domain_id(domain):return 'domain:'+domain.lower().rstrip('.')

def cert_status(expires_on,now=None):
    if not expires_on:return 'unknown'
    try:
        expiry=datetime.fromisoformat(expires_on.replace('Z','+00:00'))
        if expiry.tzinfo is None:expiry=expiry.replace(tzinfo=timezone.utc)
        current=now or datetime.now(timezone.utc)
        if current.tzinfo is None:current=current.replace(tzinfo=timezone.utc)
        days=(expiry-current.astimezone(timezone.utc)).total_seconds()/86400
        return 'expired' if days<=0 else 'expiring' if days<=30 else 'valid'
    except (ValueError,AttributeError):return 'unknown'

class GraphService:
    def __init__(self,docker_adapter,npm_adapter,service_provider,engine_id=None,adguard_adapter=None):
        self.docker=docker_adapter;self.npm=npm_adapter;self.adguard=adguard_adapter;self.service_provider=service_provider
        self.engine_id=str(engine_id or getattr(docker_adapter,'engine_id','local'))
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}',self.engine_id):raise ValueError('Invalid Docker engine_id')

    @property
    def host_id(self):return f'host:docker-engine:{self.engine_id}'
    def container_id(self,native_id):return f'docker_container:{self.engine_id}:{native_id}'
    def network_id(self,native_id):return f'docker_network:{self.engine_id}:{native_id}'

    @staticmethod
    def _node(node_id,node_type,name,state,source,metadata):
        return GraphNode(id=node_id,type=node_type,name=str(name or node_id),state=str(state or 'unknown'),source=source,metadata=metadata,url='/api/graph/nodes/'+quote(node_id,safe=''))

    @staticmethod
    def _edge(source_node,target_node,edge_type,confidence,evidence,source):
        evidence_source='docker_npm_correlation' if source=='correlation' else source
        return GraphEdge(id=stable_edge_id(source_node,edge_type,target_node),source_node=source_node,target_node=target_node,type=edge_type,confidence=confidence,evidence=list(dict.fromkeys(str(x) for x in evidence if x)),source=source,manual=False,evidence_source=evidence_source)

    def build(self,manual_edges=())->GraphDocument:
        nodes={};edges={};sources=[]
        # Source errors are intentionally classified and never include upstream body text.
        def add_source(source_id,status,error=None):sources.append(GraphSource(id=source_id,status=status,error=error))
        container_rows=[];network_rows=[];container_details={}
        try:container_rows=self.docker.containers();add_source('docker_containers','available')
        except DockerAPIError: add_source('docker_containers','unavailable','adapter_unavailable')
        try:network_rows=self.docker.networks();add_source('docker_networks','available')
        except DockerAPIError: add_source('docker_networks','unavailable','adapter_unavailable')
        docker_available=any(x.status=='available' for x in sources if x.id.startswith('docker_'))
        host_id=self.host_id
        host_name='Local Docker Engine' if self.engine_id=='local' else f'Docker Engine ({self.engine_id})'
        nodes[host_id]=self._node(host_id,'host',host_name,'available' if docker_available else 'unknown','docker',{'mode':self.docker.mode,'engine_id':self.engine_id})
        network_ids_by_name={str(raw.get('Name')):self.network_id(raw.get('Id') or raw.get('Name')) for raw in network_rows if raw.get('Name')}
        # Detailed inspect is read-only and never copies Config.Env or arbitrary labels.
        detail_failures=0
        for row in container_rows:
            cid=row.get('Id') or row.get('id')
            if not cid:continue
            name=(row.get('Names') or [row.get('Name','')])[0].lstrip('/')
            try:detail=self.docker.container(cid);container_details[cid]=detail
            except DockerAPIError:detail={};detail_failures+=1
            state=row.get('State') or ((detail.get('State') or {}).get('Status')) or 'unknown'
            network_details=(detail.get('NetworkSettings') or {}).get('Networks') or row.get('NetworkSettings',{}).get('Networks') or {}
            ports=[]
            for item in row.get('Ports') or []:
                ports.append({'private':item.get('PrivatePort'),'public':item.get('PublicPort'),'protocol':item.get('Type'),'ip':item.get('IP')})
            image=row.get('Image') or (detail.get('Config') or {}).get('Image')
            node_id=self.container_id(cid)
            nodes[node_id]=self._node(node_id,'docker_container',name,state,'docker',{'engine_id':self.engine_id,'engine_container_id':str(cid),'image':image,'created':detail.get('Created') or row.get('Created'),'started_at':(detail.get('State') or {}).get('StartedAt'),'published_ports':ports,'networks':{key:{'ip':value.get('IPAddress'),'aliases':value.get('Aliases') or []} for key,value in network_details.items()},'restart_policy':((detail.get('HostConfig') or {}).get('RestartPolicy') or {}).get('Name')})
            edge=self._edge(node_id,host_id,'runs_on','confirmed',['Docker Engine returned this container in its container inventory'],'docker')
            edges[edge.id]=edge
            for net_name in network_details:
                target=network_ids_by_name.get(net_name,self.network_id(net_name))
                edge=self._edge(node_id,target,'connected_to','confirmed',[f'Docker inspect attaches container to network {net_name}'],'docker')
                edges[edge.id]=edge
        if detail_failures:
            sources=[s.model_copy(update={'status':'partial','error':'some_container_details_unavailable'}) if s.id=='docker_containers' else s for s in sources]
        for raw in network_rows:
            network_id=raw.get('Id') or raw.get('Name')
            if not network_id:continue
            ips=[]
            for cfg in ((raw.get('IPAM') or {}).get('Config') or []):
                if cfg.get('Subnet'):ips.append({'subnet':cfg.get('Subnet'),'gateway':cfg.get('Gateway')})
            node_id=self.network_id(network_id)
            nodes[node_id]=self._node(node_id,'docker_network',raw.get('Name') or network_id,'available','docker',{'engine_id':self.engine_id,'engine_network_id':str(network_id),'driver':raw.get('Driver'),'scope':raw.get('Scope'),'subnets':ips})
        try:
            service_rows=self.service_provider()
            add_source('service_catalog','available')
        except Exception:
            service_rows=[];add_source('service_catalog','unavailable','catalog_unavailable')
        service_nodes={}
        for item in service_rows:
            node_id=f"service:{item['id']}";safe=safe_url_host(item.get('url',''))
            metadata={'category':item.get('category'),'url_host':safe.get('host') if safe else None,'url_port':safe.get('port') if safe else None,'container':item.get('container') or ''}
            nodes[node_id]=self._node(node_id,'service',item.get('name'), 'cataloged','service_catalog',metadata);service_nodes[item['id']]=node_id
            if safe and (domain:=domain_candidate(safe['host'])):
                did=domain_id(domain)
                if did not in nodes:nodes[did]=self._node(did,'domain',domain,'cataloged','service_catalog',{'domain':domain,'sources':['service_catalog']})
                else:nodes[did].metadata['sources']=sorted(set(nodes[did].metadata.get('sources',[])+['service_catalog']))
                edge=self._edge(node_id,did,'exposes','probable',['Service Catalog URL identifies this domain'],'service_catalog');edges[edge.id]=edge
        container_candidates=self._container_candidates(container_rows,container_details,nodes,self.engine_id)
        for item in service_rows:
            service_id=f"service:{item['id']}";configured=(item.get('container') or '').strip().lower().lstrip('/')
            if not configured:continue
            matches=[c for c in container_candidates if configured in {c['id'].lower(),c['engine_container_id'],c['name'].lower(),*c['aliases']}]
            for match in matches:
                confidence='confirmed' if configured==match['engine_container_id'] else 'weak'
                evidence=['Service Catalog container metadata matches exact Docker container ID' if confidence=='confirmed' else 'Service Catalog container metadata matches container name/alias only']
                if len(matches)>1:confidence='weak';evidence.append('Ambiguous: metadata matches multiple containers')
                edge=self._edge(service_id,match['id'],'belongs_to',confidence,evidence,'service_catalog');edges[edge.id]=edge
        npm_data={}
        npm_methods=(('npm_proxy_hosts',self.npm.proxy_hosts),('npm_redirection_hosts',self.npm.redirection_hosts),('npm_dead_hosts',self.npm.dead_hosts),('npm_certificates',self.npm.certificates))
        npm_blocked=None
        for source_id,method in npm_methods:
            if npm_blocked:
                add_source(source_id,'unavailable',npm_blocked);npm_data[source_id]=[];continue
            try:npm_data[source_id]=method();add_source(source_id,'available')
            except NPMError as exc:
                error='authentication_failed' if isinstance(exc,NPMAuthenticationError) else 'adapter_unavailable' if isinstance(exc,NPMUnavailable) else 'invalid_response'
                npm_data[source_id]=[];add_source(source_id,'unavailable',error)
                if isinstance(exc,(NPMAuthenticationError,NPMUnavailable)):npm_blocked=error
        certs={x.get('id'):x for x in npm_data['npm_certificates'] if isinstance(x,dict)}
        domains_by_host={}
        for source_id,node_type in (('npm_proxy_hosts','npm_proxy_host'),('npm_redirection_hosts','npm_redirection_host'),('npm_dead_hosts','npm_dead_host')):
            for raw in npm_data[source_id]:
                host_id=raw.get('id')
                if host_id is None:continue
                node_id=f'{node_type}:{host_id}';domains=sorted({d for item in raw.get('domain_names') or [] if (d:=domain_candidate(item))})
                cert=raw.get('certificate') or certs.get(raw.get('certificate_id')) or {}
                expires=cert.get('expires_on') if isinstance(cert,dict) else None
                state='enabled' if raw.get('enabled') else 'disabled'
                metadata={'domain_names':domains,'certificate_id':raw.get('certificate_id'),'certificate_expires_on':expires,'certificate_status':cert_status(expires)}
                if node_type=='npm_proxy_host':metadata.update({'forward_host':safe_backend_host(raw.get('forward_host')),'forward_port':raw.get('forward_port'),'forward_scheme':raw.get('forward_scheme') if raw.get('forward_scheme') in {'http','https'} else None,'ssl_forced':bool(raw.get('ssl_forced')),'ssl_enabled':bool(raw.get('certificate_id'))})
                elif node_type=='npm_redirection_host':metadata.update({'forward_domain_name':domain_candidate(raw.get('forward_domain_name')),'forward_scheme':raw.get('forward_scheme') if raw.get('forward_scheme') in {'http','https'} else None,'forward_http_code':raw.get('forward_http_code')})
                nodes[node_id]=self._node(node_id,node_type,', '.join(domains) or f'{node_type} {host_id}',state,'npm',metadata);domains_by_host[node_id]=domains
                for domain in domains:
                    did=domain_id(domain)
                    if did not in nodes:nodes[did]=self._node(did,'domain',domain,state,'npm',{'domain':domain,'sources':['npm']})
                    else:nodes[did].metadata['sources']=sorted(set(nodes[did].metadata.get('sources',[])+['npm']))
                    edge=self._edge(node_id,did,'exposes','confirmed',[f'NPM host {host_id} declares domain {domain}'],'npm');edges[edge.id]=edge
                if node_type=='npm_redirection_host':
                    domain=domain_candidate(raw.get('forward_domain_name'))
                    if domain:
                        did=domain_id(domain)
                        if did not in nodes:nodes[did]=self._node(did,'domain',domain,'available','npm',{'domain':domain,'sources':['npm']})
                        edge=self._edge(node_id,did,'routes_to','confirmed',[f'NPM redirection host forwards to {domain}'],'npm');edges[edge.id]=edge
        for raw in npm_data['npm_proxy_hosts']:
            host_id=raw.get('id');source_node=f'npm_proxy_host:{host_id}'
            if source_node not in nodes:continue
            backend=safe_backend_host(raw.get('forward_host')) or '';port=raw.get('forward_port')
            matches=[]
            for candidate in container_candidates:
                evidence=[];host_match=False;ip_match=backend in candidate['ips'];alias_match=backend in candidate['aliases'];name_match=backend==candidate['name'].lower()
                if ip_match:evidence.append(f'Backend IP {backend} equals Docker container network IP')
                if alias_match:evidence.append(f'Backend hostname {backend} equals Docker network alias')
                if name_match:evidence.append(f'Backend hostname {backend} equals Docker container name')
                host_match=ip_match or alias_match or name_match
                internal_match=port in candidate['internal_ports'];published_match=port in candidate['published_ports']
                if internal_match:evidence.append(f'Backend port {port} matches container port')
                if published_match:evidence.append(f'Backend port {port} matches published port')
                if host_match:
                    confidence='confirmed' if ip_match and internal_match else 'probable' if (alias_match or name_match) and internal_match or ip_match and (internal_match or published_match) else 'weak'
                    matches.append((candidate,confidence,evidence))
            service_matches=[]
            for service in service_rows:
                endpoint=safe_url_host(service.get('url',''))
                if endpoint and endpoint['host']==backend and endpoint['port']==port:service_matches.append(service)
            if len(matches)>1:
                for candidate,_,evidence in matches:
                    edge=self._edge(source_node,candidate['id'],'routes_to','weak',evidence+['Ambiguous backend: multiple containers match this host and port'],'correlation');edges[edge.id]=edge
            elif matches:
                candidate,confidence,evidence=matches[0]
                edge=self._edge(source_node,candidate['id'],'routes_to',confidence,evidence,'correlation');edges[edge.id]=edge
            if len(service_matches)>1:
                for service in service_matches:
                    edge=self._edge(source_node,service_nodes[service['id']],'routes_to','weak',['NPM backend matches Service Catalog endpoint','Ambiguous: multiple catalog services use this endpoint'],'correlation');edges[edge.id]=edge
            elif service_matches:
                service=service_matches[0]
                edge=self._edge(source_node,service_nodes[service['id']],'routes_to','probable',['NPM backend hostname and port exactly match Service Catalog URL metadata'],'correlation');edges[edge.id]=edge
        if self.adguard is not None:
            try:
                rewrites=self.adguard.list_rewrites();add_source('adguard','available')
                server_id='dns_server:adguard-home'
                nodes[server_id]=self._node(server_id,'dns_server','AdGuard Home','available','adguard',{'mode':self.adguard.mode})
                rewrite_by_domain={}
                for record in rewrites:
                    rid=record.get('id') or rewrite_id(record['domain'],record['answer'])
                    domain=record['domain'];answer=record['answer'];rtype=record.get('record_type','CNAME')
                    node_id=rid
                    nodes[node_id]=self._node(node_id,'dns_rewrite',domain,'enabled' if record.get('enabled') is not False else 'disabled','adguard',{'domain':domain,'answer':answer,'record_type':rtype,'enabled':record.get('enabled'),'source':'adguard_home','managed_by_homelab_manager':bool(record.get('managed_by_homelab_manager'))})
                    rewrite_by_domain[domain.lower()]=node_id
                    owner_domain=domain_candidate(domain) or domain.lower().removeprefix('*.')
                    owner_id=domain_id(owner_domain)
                    if owner_id not in nodes:nodes[owner_id]=self._node(owner_id,'domain',owner_domain,'available','adguard',{'domain':owner_domain,'sources':['adguard']})
                    edge=self._edge(node_id,owner_id,'resolves_domain','confirmed',[f'AdGuard rewrite rule applies to domain {domain}'],'adguard');edges[edge.id]=edge
                    if record.get('managed_by_homelab_manager'):
                        edge=self._edge(node_id,server_id,'managed_by','confirmed',['SQLite ownership record identifies Homelab Manager as creator'],'adguard');edges[edge.id]=edge
                    target_domain=domain_candidate(answer) if rtype=='CNAME' else None
                    if target_domain:
                        did=domain_id(target_domain)
                        if did not in nodes:nodes[did]=self._node(did,'domain',target_domain,'available','adguard',{'domain':target_domain,'sources':['adguard']})
                        edge=self._edge(node_id,did,'resolves_to','confirmed',[f'AdGuard CNAME rewrite {domain} targets hostname {target_domain}'],'adguard');edges[edge.id]=edge
                    elif rtype in {'A','AAAA'}:
                        endpoint_id='dns_endpoint:'+answer.lower()
                        if endpoint_id not in nodes:nodes[endpoint_id]=self._node(endpoint_id,'dns_endpoint',answer,'available','adguard',{'ip':answer,'record_type':rtype})
                        edge=self._edge(node_id,endpoint_id,'resolves_to','confirmed',[f'AdGuard {rtype} rewrite answer is {answer}'],'adguard');edges[edge.id]=edge
                        ip_matches=[candidate for candidate in container_candidates if answer.lower() in candidate['ips']]
                        if len(ip_matches)==1:
                            edge=self._edge(endpoint_id,ip_matches[0]['id'],'resolves_to','probable',[f'DNS answer {answer} equals Docker container network IP'],'docker_adguard_correlation');edges[edge.id]=edge
                        elif len(ip_matches)>1:
                            for candidate in ip_matches:
                                edge=self._edge(endpoint_id,candidate['id'],'resolves_to','weak',[f'DNS answer {answer} matches a Docker IP but is ambiguous'],'docker_adguard_correlation');edges[edge.id]=edge
                    for service in service_rows:
                        endpoint=safe_url_host(service.get('url',''))
                        if endpoint and endpoint['host']==domain.lower().removeprefix('*.'):
                            edge=self._edge(node_id,service_nodes[service['id']],'resolves_to','probable',['Exact DNS rewrite domain matches the Service Catalog URL hostname'],'adguard_service_correlation');edges[edge.id]=edge
                        elif endpoint and rtype in {'A','AAAA'} and endpoint['host']==answer.lower():
                            edge=self._edge(node_id,service_nodes[service['id']],'resolves_to','probable',[f'Exact DNS {rtype} answer {answer} matches the Service Catalog URL IP'],'adguard_service_correlation');edges[edge.id]=edge
            except AdGuardError as exc:
                error='authentication_failed' if isinstance(exc,AdGuardAuthenticationError) else 'adapter_unavailable' if isinstance(exc,AdGuardUnavailable) else 'invalid_response'
                add_source('adguard','unavailable',error)
        # Bound CNAME-chain expansion and break cycles. Direct target edges above remain visible.
        for start_domain,start_id in list(rewrite_by_domain.items()) if self.adguard is not None and 'rewrite_by_domain' in locals() else []:
            seen={start_domain};cursor=start_domain
            for _ in range(16):
                node_id=rewrite_by_domain.get(cursor)
                if not node_id:break
                target=nodes[node_id].metadata.get('answer','').lower().rstrip('.')
                target_node=rewrite_by_domain.get(target)
                if not target_node or target in seen:break
                edge=self._edge(node_id,target_node,'resolves_to','probable',['CNAME chain follows another AdGuard rewrite; traversal bounded to 16 hops'],'adguard');edges[edge.id]=edge
                seen.add(target);cursor=target
        # Manual data survives source outages using the node snapshots saved at creation.
        manual_signatures=set()
        for raw in manual_edges:
            try:
                edge=GraphEdge.model_validate(raw)
            except Exception:continue
            for key in ('source_node','target_node'):
                node_id=getattr(edge,key)
                snapshot=raw.get(key+'_snapshot')
                if node_id not in nodes and isinstance(snapshot,dict):
                    try:nodes[node_id]=GraphNode.model_validate(snapshot).model_copy(update={'state':'source_unavailable'})
                    except Exception:pass
            if edge.source_node not in nodes or edge.target_node not in nodes:continue
            edge=edge.model_copy(update={'evidence_source':raw.get('evidence_source') or 'operator_assertion'})
            signature=(edge.source_node,edge.type,edge.target_node);manual_signatures.add(signature);edges[edge.id]=edge
        edges={key:value for key,value in edges.items() if value.manual or (value.source_node,value.type,value.target_node) not in manual_signatures}
        nodes_out=sorted(nodes.values(),key=lambda x:(x.type,x.name.lower(),x.id))
        edges_out=sorted(edges.values(),key=lambda x:(x.type,x.source_node,x.target_node,x.id))
        return GraphDocument(nodes=nodes_out,edges=edges_out,sources=sources,generated_at=datetime.now(timezone.utc).isoformat())

    @staticmethod
    def _container_candidates(rows,details,nodes,engine_id='local'):
        result=[]
        for row in rows:
            cid=row.get('Id') or row.get('id')
            if not cid:continue
            node=nodes.get(f'docker_container:{engine_id}:{cid}')
            if not node:continue
            detail=details.get(cid,{})
            net=(detail.get('NetworkSettings') or {}).get('Networks') or row.get('NetworkSettings',{}).get('Networks') or {}
            ips={str(v.get('IPAddress') or '').lower() for v in net.values() if v.get('IPAddress')}
            aliases={str(a).lower().rstrip('.') for v in net.values() for a in v.get('Aliases') or [] if a}
            name=node.name
            internal=set();published=set()
            for exposed,mapping in ((detail.get('NetworkSettings') or {}).get('Ports') or {}).items():
                try:internal.add(int(exposed.split('/')[0]))
                except (ValueError,AttributeError):pass
                for bind in mapping or []:
                    try:published.add(int(bind.get('HostPort')))
                    except (ValueError,TypeError):pass
            for p in row.get('Ports') or []:
                try:
                    if p.get('PrivatePort'):internal.add(int(p['PrivatePort']))
                    if p.get('PublicPort'):published.add(int(p['PublicPort']))
                except (ValueError,TypeError):pass
            result.append({'id':node.id,'engine_container_id':str(cid).lower(),'name':name,'ips':ips,'aliases':aliases,'internal_ports':internal,'published_ports':published})
        return result

    def filtered(self,document:GraphDocument,node_type=None,state=None,source=None,confidence=None,q=None):
        if node_type and node_type not in NODE_TYPES:raise ValueError('Unknown graph node type')
        if confidence and confidence not in CONFIDENCE_LEVELS:raise ValueError('Unknown confidence level')
        query=(q or '').strip().lower()
        edge_matches=[e for e in document.edges if (not confidence or e.confidence==confidence) and (not source or e.source==source) and (not query or query in e.id.lower() or any(query in item.lower() for item in e.evidence))]
        edge_endpoint_ids={endpoint for e in edge_matches for endpoint in (e.source_node,e.target_node)}
        nodes=[node for node in document.nodes if (not node_type or node.type==node_type) and (not state or node.state==state) and (not source or node.source==source or node.id in edge_endpoint_ids) and (not query or query in node.id.lower() or query in node.name.lower() or query in json.dumps(node.metadata,sort_keys=True).lower() or node.id in edge_endpoint_ids)]
        ids={n.id for n in nodes}
        edges=[e for e in edge_matches if e.source_node in ids and e.target_node in ids]
        return GraphDocument(nodes=nodes,edges=edges,sources=document.sources,generated_at=document.generated_at)
