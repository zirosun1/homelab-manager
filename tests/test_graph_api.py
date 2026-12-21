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
    node=next(n for n in graph['nodes'] if n['id']=='docker_container:local:mock-a1')
    assert c.get('/api/graph/nodes/'+node['id']).json()['name']=='homepage'
    edge=graph['edges'][0]
    assert c.get('/api/graph/edges/'+edge['id']).status_code==200
    body={'source_node':'docker_container:local:mock-a1','target_node':'host:docker-engine:local','type':'runs_on','confidence':'confirmed','evidence':['Verified in local graph test']}
    created=c.post('/api/graph/manual-relationships',json=body)
    assert created.status_code==201 and created.json()['manual'] is True
    assert created.json()['evidence_source']=='operator_assertion'
    edge_id=created.json()['id']
    assert c.post('/api/graph/manual-relationships',json=body).status_code==409
    assert any(e['id']==edge_id for e in c.get('/api/graph').json()['edges'])
    assert any(e['id']==edge_id for e in c.get('/api/graph?source=manual').json()['edges'])
    shown=next(e for e in c.get('/api/graph').json()['edges'] if e['id']==edge_id)
    assert shown['evidence_source']=='operator_assertion' and shown['manual'] is True
    updated={**body,'confidence':'probable','evidence':['Reviewed by operator']}
    response=c.put('/api/graph/manual-relationships/'+edge_id,json=updated)
    assert response.json()['confidence']=='probable' and response.json()['evidence_source']=='operator_assertion'
    # A new DB connection, as used after process restart, still reads the stored relationship.
    with main.db() as con: assert con.execute('select count(*) from graph_manual_relationships').fetchone()[0]==1
    assert c.delete('/api/graph/manual-relationships/'+edge_id).json()['deleted'] is True
    assert c.delete('/api/graph/manual-relationships/'+edge_id).status_code==404


def test_graph_api_rejects_bad_relationship_endpoints_and_secret_evidence(tmp_path,monkeypatch):
    c=client_for(tmp_path,monkeypatch)
    invalid={'source_node':'npm_proxy_host:101','target_node':'docker_network:local:mock-net','type':'runs_on','evidence':['operator says so']}
    assert c.post('/api/graph/manual-relationships',json=invalid).status_code==422
    missing={'source_node':'unknown','target_node':'host:docker-engine:local','type':'runs_on','evidence':['operator says so']}
    assert c.post('/api/graph/manual-relationships',json=missing).status_code==422
    secret={'source_node':'docker_container:local:mock-a1','target_node':'host:docker-engine:local','type':'runs_on','evidence':['token=supersecret']}
    assert c.post('/api/graph/manual-relationships',json=secret).status_code==422
    blank={**secret,'evidence':['   ']}
    assert c.post('/api/graph/manual-relationships',json=blank).status_code==422
    assert c.get('/graph').status_code==200
    html=c.get('/graph').text
    assert 'service-graph' in html and 'graph-search' in html and 'manual-form' in html
    assert 'Manual operator assertion' in html and 'manual-edge' in html
    manual_confidence=html.split('id="manual-confidence"',1)[1].split('</select>',1)[0]
    assert '<option>confirmed</option>' not in manual_confidence


def test_legacy_single_engine_manual_relationship_ids_migrate(tmp_path,monkeypatch):
    c=client_for(tmp_path,monkeypatch)
    old_source='docker_container:mock-a1';old_target='host:docker-engine'
    source={'id':old_source,'type':'docker_container','name':'homepage','state':'running','source':'docker','metadata':{},'url':'/api/graph/nodes/docker_container%3Amock-a1'}
    target={'id':old_target,'type':'host','name':'Local Docker Engine','state':'available','source':'docker','metadata':{},'url':'/api/graph/nodes/host%3Adocker-engine'}
    with main.db() as con:
        con.execute('INSERT INTO graph_manual_relationships(id,source_node,target_node,type,confidence,evidence,source_node_snapshot,target_node_snapshot) VALUES(?,?,?,?,?,?,?,?)',('manual:legacy',old_source,old_target,'runs_on','probable','["operator confirmed"]',json.dumps(source),json.dumps(target)))
    graph=c.get('/api/graph').json()
    assert any(n['id']=='docker_container:local:mock-a1' for n in graph['nodes'])
    edge=next(e for e in graph['edges'] if e['id']=='manual:legacy')
    assert edge['source_node']=='docker_container:local:mock-a1'
    assert edge['target_node']=='host:docker-engine:local'
    assert edge['evidence_source']=='operator_assertion'
