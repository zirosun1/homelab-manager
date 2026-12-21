import json
from fastapi.testclient import TestClient
from app import main


def client_for(tmp_path,monkeypatch):
    monkeypatch.setattr(main,'DB_PATH',str(tmp_path/'graph.sqlite'))
    return TestClient(main.app)


def test_graph_routes_filters_and_manual_crud_persist(tmp_path,monkeypatch):
    c=client_for(tmp_path,monkeypatch)
    graph=c.get('/api/graph').json()
    assert graph['nodes'] and graph['edges']
    assert c.get('/api/graph?node_type=broken').status_code==422
    assert c.get('/api/graph?confidence=broken').status_code==422
    assert c.get('/api/graph?source=manual').json()['edges']==[]
    node=next(n for n in graph['nodes'] if n['id']=='docker_container:mock-a1')
    assert c.get('/api/graph/nodes/'+node['id']).json()['name']=='homepage'
    edge=graph['edges'][0]
    assert c.get('/api/graph/edges/'+edge['id']).status_code==200
    body={'source_node':'docker_container:mock-a1','target_node':'host:docker-engine','type':'runs_on','confidence':'confirmed','evidence':['Verified in local graph test']}
    created=c.post('/api/graph/manual-relationships',json=body)
    assert created.status_code==201 and created.json()['manual'] is True
    edge_id=created.json()['id']
    assert c.post('/api/graph/manual-relationships',json=body).status_code==409
    assert any(e['id']==edge_id for e in c.get('/api/graph').json()['edges'])
    assert any(e['id']==edge_id for e in c.get('/api/graph?source=manual').json()['edges'])
    updated={**body,'confidence':'probable','evidence':['Reviewed by operator']}
    assert c.put('/api/graph/manual-relationships/'+edge_id,json=updated).json()['confidence']=='probable'
    # A new DB connection, as used after process restart, still reads the stored relationship.
    with main.db() as con: assert con.execute('select count(*) from graph_manual_relationships').fetchone()[0]==1
    assert c.delete('/api/graph/manual-relationships/'+edge_id).json()['deleted'] is True
    assert c.delete('/api/graph/manual-relationships/'+edge_id).status_code==404


def test_graph_api_rejects_bad_relationship_endpoints_and_secret_evidence(tmp_path,monkeypatch):
    c=client_for(tmp_path,monkeypatch)
    invalid={'source_node':'npm_proxy_host:101','target_node':'docker_network:mock-net','type':'runs_on','evidence':['operator says so']}
    assert c.post('/api/graph/manual-relationships',json=invalid).status_code==422
    missing={'source_node':'unknown','target_node':'host:docker-engine','type':'runs_on','evidence':['operator says so']}
    assert c.post('/api/graph/manual-relationships',json=missing).status_code==422
    secret={'source_node':'docker_container:mock-a1','target_node':'host:docker-engine','type':'runs_on','evidence':['token=supersecret']}
    assert c.post('/api/graph/manual-relationships',json=secret).status_code==422
    blank={**secret,'evidence':['   ']}
    assert c.post('/api/graph/manual-relationships',json=blank).status_code==422
    assert c.get('/graph').status_code==200
    html=c.get('/graph').text
    assert 'service-graph' in html and 'graph-search' in html and 'manual-form' in html
