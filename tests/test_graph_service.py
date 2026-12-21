from app.docker_adapter import DockerAdapter, DockerAPIError
from app.npm_adapter import NPMAdapter
from app.graph_service import GraphService, cert_status
from datetime import datetime, timezone, timedelta


def build(docker=None, npm=None, services=None):
    return GraphService(docker or DockerAdapter('mock'), npm or NPMAdapter('mock'), lambda: services or []).build()


def test_graph_joins_docker_npm_and_catalog_with_evidence():
    doc=build(services=[{'id':7,'name':'Homepage','url':'http://homepage:3000','container':'homepage'}])
    ids={n.id for n in doc.nodes}
    assert 'docker_container:local:mock-a1' in ids and 'docker_container:local:mock-b2' in ids
    assert 'docker_network:local:mock-net' in ids and 'npm_proxy_host:101' in ids
    assert 'domain:homepage.example.test' in ids
    linked=next(e for e in doc.edges if e.source_node=='npm_proxy_host:101' and e.target_node=='docker_container:local:mock-a1')
    assert linked.confidence=='probable' and 'network alias' in ' '.join(linked.evidence)
    assert any(e.type=='connected_to' and e.target_node=='docker_network:local:mock-net' for e in doc.edges)
    assert not any('Env' in str(n.metadata) for n in doc.nodes)


def test_name_match_alone_is_weak_and_missing_endpoint_is_not_linked():
    # Mock adapter's homepage name is an alias; with no matching port evidence it must remain weak.
    npm=NPMAdapter('mock')
    npm.proxy_hosts=lambda:[{'id':900,'domain_names':['ambiguous.test'],'forward_host':'homepage','forward_port':9999,'enabled':True}]
    npm.redirection_hosts=lambda:[];npm.dead_hosts=lambda:[];npm.certificates=lambda:[]
    doc=build(npm=npm)
    edges=[e for e in doc.edges if e.source_node=='npm_proxy_host:900' and e.target_node=='docker_container:local:mock-a1']
    assert len(edges)==1 and edges[0].confidence=='weak'
    assert not any(e.source_node=='npm_proxy_host:900' and e.target_node=='docker_container:local:mock-b2' for e in doc.edges)


def test_ambiguous_endpoint_is_weak():
    docker=DockerAdapter('mock')
    original=docker.containers
    rows=original()+[dict(original()[0],Id='mock-c3',Names=['/homepage-copy'])]
    docker.containers=lambda:rows
    original_inspect=docker.container
    docker.container=lambda cid: original_inspect('mock-a1') if cid=='mock-c3' else original_inspect(cid)
    doc=build(docker=docker)
    hits=[e for e in doc.edges if e.source_node=='npm_proxy_host:101' and e.type=='routes_to' and e.target_node.startswith('docker_container:local:')]
    assert hits and all(e.confidence=='weak' for e in hits)
    assert all(any('Ambiguous backend' in x for x in e.evidence) for e in hits)


def test_one_source_failure_keeps_available_graph():
    class DownDocker:
        mode='real'
        def containers(self): raise DockerAPIError('offline')
        def networks(self): return []
    doc=build(docker=DownDocker())
    assert any(n.type=='npm_proxy_host' for n in doc.nodes)
    assert next(s for s in doc.sources if s.id=='docker_containers').status=='unavailable'
    assert next(s for s in doc.sources if s.id=='npm_proxy_hosts').status=='available'


def test_filters_include_manual_relationship_source_endpoints():
    service=GraphService(DockerAdapter('mock'),NPMAdapter('mock'),lambda:[])
    doc=service.build()
    host='host:docker-engine:local';container='docker_container:local:mock-a1'
    from app.graph_service import GraphEdge
    manual=GraphEdge(id='manual:test',source_node=container,target_node=host,type='runs_on',confidence='confirmed',evidence=['operator verified'],source='manual',manual=True)
    doc.edges.append(manual)
    filtered=service.filtered(doc,source='manual')
    assert filtered.edges==[manual]
    assert {n.id for n in filtered.nodes}=={container,host}


def test_backend_credentials_are_not_graph_metadata():
    npm=NPMAdapter('mock')
    npm.proxy_hosts=lambda:[{'id':901,'domain_names':['private.test'],'forward_host':'alice:secret@backend.internal','forward_port':443,'enabled':True}]
    npm.redirection_hosts=lambda:[];npm.dead_hosts=lambda:[];npm.certificates=lambda:[]
    doc=build(npm=npm)
    node=next(n for n in doc.nodes if n.id=='npm_proxy_host:901')
    assert node.metadata['forward_host']=='backend.internal'
    assert 'alice' not in str(doc.model_dump()) and 'secret' not in str(doc.model_dump())


def test_engine_scoped_ids_are_unique_and_stable():
    one=DockerAdapter('mock',engine_id='engine-a')
    two=DockerAdapter('mock',engine_id='engine-b')
    a=build(docker=one);b=build(docker=two);again=build(docker=one)
    a_ids={n.id for n in a.nodes};b_ids={n.id for n in b.nodes}
    assert 'host:docker-engine:engine-a' in a_ids
    assert 'docker_container:engine-a:mock-a1' in a_ids
    assert 'docker_network:engine-a:mock-net' in a_ids
    docker_a={n.id for n in a.nodes if n.type in {'host','docker_container','docker_network'}}
    docker_b={n.id for n in b.nodes if n.type in {'host','docker_container','docker_network'}}
    assert not (docker_a & docker_b)
    assert [n.id for n in a.nodes]==[n.id for n in again.nodes]
    assert [e.id for e in a.edges]==[e.id for e in again.edges]
    assert next(n for n in a.nodes if n.type=='host').metadata['engine_id']=='engine-a'
    exact=build(docker=one,services=[{'id':22,'name':'Exact','url':'http://exact.local:80','container':'mock-a1'}])
    relation=next(e for e in exact.edges if e.type=='belongs_to' and e.source_node=='service:22')
    assert relation.target_node=='docker_container:engine-a:mock-a1' and relation.confidence=='confirmed'


def test_cert_status_is_deterministic_for_fixed_clock_and_timezones():
    now=datetime(2035,5,10,12,0,tzinfo=timezone.utc)
    assert cert_status('2035-05-10T11:59:59Z',now)=='expired'
    assert cert_status('2035-05-17T12:00:00Z',now)=='expiring'
    assert cert_status('2035-06-09T12:00:00Z',now)=='expiring'
    assert cert_status('2035-06-10T12:00:00Z',now)=='valid'
    assert cert_status(None,now)=='unknown'
    assert cert_status('not-a-date',now)=='unknown'
    assert cert_status('2035-05-17T12:00:00',now)=='expiring'
    equivalent_now=datetime(2035,5,10,15,0,tzinfo=timezone(timedelta(hours=3)))
    assert cert_status('2035-05-10T12:00:00Z',equivalent_now)=='expired'
    assert cert_status('2035-05-17T12:00:00Z',datetime(2035,5,10,12,0))=='expiring'
