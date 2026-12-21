import httpx
import pytest
from fastapi.testclient import TestClient
from app.adguard_adapter import AdGuardAdapter, AdGuardAuthenticationError, AdGuardUnavailable, AdGuardInvalidResponse
from app import main

client = TestClient(main.app)

@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(main, 'DB_PATH', str(tmp_path / 'adguard.sqlite'))
    monkeypatch.setattr(main.app.state, 'adguard_adapter', AdGuardAdapter('mock'))


def test_adapter_uses_official_rewrite_endpoints_and_basic_auth():
    seen=[]
    def handler(request):
        seen.append((request.method, request.url.path, request.headers.get('authorization'), request.content))
        if request.url.path.endswith('/rewrite/list'):
            return httpx.Response(200,json=[])
        return httpx.Response(200)
    adapter=AdGuardAdapter('real','http://adguard.test','alice','private',transport=httpx.MockTransport(handler))
    assert adapter.list_rewrites()==[]
    adapter.add('nas.home.arpa','192.168.10.230',True)
    adapter.update('old.home.arpa','192.168.10.1','new.home.arpa','target.home.arpa')
    adapter.delete('old.home.arpa','192.168.10.1')
    assert [x[:2] for x in seen]==[('GET','/control/rewrite/list'),('POST','/control/rewrite/add'),('PUT','/control/rewrite/update'),('POST','/control/rewrite/delete')]
    assert all(x[2].startswith('Basic ') for x in seen)
    assert b'password' not in b''.join(x[3] for x in seen)
    assert b'"target"' in seen[2][3] and b'"update"' in seen[2][3]


def test_adapter_normalizes_records_and_rejects_malformed_response():
    rows=client.get('/api/adguard/rewrites').json()['rewrites']
    assert {x['record_type'] for x in rows}=={'A','CNAME'}
    assert any(x['domain']=='*.apps.home.arpa' for x in rows)
    adapter=AdGuardAdapter('real','http://adguard.test','u','p',transport=httpx.MockTransport(lambda req:httpx.Response(200,json={'bad':True})))
    with pytest.raises(AdGuardInvalidResponse):adapter.list_rewrites()


def test_adapter_auth_timeout_and_secret_redaction():
    unauthorized=AdGuardAdapter('real','http://adguard.test','secret-user','secret-password',transport=httpx.MockTransport(lambda req:httpx.Response(401)))
    with pytest.raises(AdGuardAuthenticationError):unauthorized.list_rewrites()
    timeout=AdGuardAdapter('real','http://adguard.test','u','p',transport=httpx.MockTransport(lambda req:(_ for _ in ()).throw(httpx.ReadTimeout('secret-password'))))
    with pytest.raises(AdGuardUnavailable) as exc:timeout.list_rewrites()
    assert 'secret-password' not in str(exc.value)
    main.app.state.adguard_adapter=unauthorized
    response=client.get('/api/adguard/rewrites')
    assert response.status_code==502 and 'secret-password' not in response.text and 'secret-user' not in response.text


def test_credentials_are_absent_from_frontend_graph_and_ownership_database():
    main.app.state.adguard_adapter=AdGuardAdapter('mock')
    body=client.get('/api/adguard/rewrites').text+client.get('/api/graph').text
    html=open('app/static/index.html',encoding='utf-8').read()
    assert 'ADGUARD_PASSWORD' not in html and 'Authorization' not in html
    assert 'secret-password' not in body and 'Authorization' not in body
    with main.db() as con:
        columns={row['name'] for row in con.execute('PRAGMA table_info(adguard_managed_rewrites)')}
        assert columns=={'id','domain','answer'}


def test_api_create_update_delete_ownership_and_duplicate_protection():
    created=client.post('/api/adguard/rewrites',json={'domain':'new.home.arpa','answer':'2001:db8::1','enabled':True})
    assert created.status_code==201
    row=created.json(); assert row['record_type']=='AAAA' and row['managed_by_homelab_manager'] is True
    assert client.post('/api/adguard/rewrites',json={'domain':'new.home.arpa','answer':'192.0.2.1'}).status_code==409
    updated=client.put('/api/adguard/rewrites/'+row['id'],json={'domain':'new.home.arpa','answer':'target.home.arpa'} )
    assert updated.status_code==200 and updated.json()['record_type']=='CNAME' and updated.json()['managed_by_homelab_manager'] is True
    assert client.delete('/api/adguard/rewrites/'+updated.json()['id']).json()['deleted'] is True
    assert client.post('/api/adguard/rewrites',json={'domain':'bad domain','answer':'999.1.1.1'}).status_code==422
    assert client.post('/api/adguard/rewrites',json={'domain':'bad.home.arpa','answer':'999.1.1.1'}).status_code==422


def test_unmanaged_record_requires_explicit_confirmation():
    rows=client.get('/api/adguard/rewrites').json()['rewrites']; unmanaged=rows[0]
    assert unmanaged['managed_by_homelab_manager'] is False
    assert client.put('/api/adguard/rewrites/'+unmanaged['id'],json={'domain':unmanaged['domain'],'answer':'192.0.2.55'}).status_code==409
    assert client.put('/api/adguard/rewrites/'+unmanaged['id'],json={'domain':unmanaged['domain'],'answer':'192.0.2.55','confirm_unmanaged':True}).status_code==200
    assert next(x for x in client.get('/api/adguard/rewrites').json()['rewrites'] if x['domain']=='nas.home.arpa')['managed_by_homelab_manager'] is False
    rows=client.get('/api/adguard/rewrites').json()['rewrites'];unmanaged=next(x for x in rows if x['domain']=='nas.home.arpa')
    assert client.delete('/api/adguard/rewrites/'+unmanaged['id']).status_code==409
    assert client.delete('/api/adguard/rewrites/'+unmanaged['id']+'?confirm_unmanaged=true').status_code==200


def test_graph_dns_nodes_links_and_partial_availability():
    service=client.post('/api/services',json={'name':'Homepage','url':'https://homepage.example.test'}).json()
    created=client.post('/api/adguard/rewrites',json={'domain':'homepage.example.test','answer':'192.168.10.230'}).json()
    graph=client.get('/api/graph').json()
    nodes={x['id']:x for x in graph['nodes']}
    assert 'dns_server:adguard-home' in nodes and created['id'] in nodes
    assert nodes[created['id']]['metadata']['managed_by_homelab_manager'] is True
    edges=[x for x in graph['edges'] if x['source_node']==created['id']]
    assert any(x['type']=='resolves_to' for x in edges)
    assert any(x['target_node']==f"service:{service['id']}" for x in edges)
    class Offline:
        mode='mock'
        def list_rewrites(self):raise AdGuardUnavailable('secret')
    main.app.state.adguard_adapter=Offline()
    partial=client.get('/api/graph').json()
    source=next(x for x in partial['sources'] if x['id']=='adguard')
    assert source['status']=='unavailable' and source['error']=='adapter_unavailable'
    assert any(x['type']=='service' for x in partial['nodes'])


def test_graph_does_not_correlate_dns_by_similar_service_name():
    service=client.post('/api/services',json={'name':'NAS Home','url':'https://totally-different.example.test'}).json()
    record=next(x for x in client.get('/api/adguard/rewrites').json()['rewrites'] if x['domain']=='nas.home.arpa')
    graph=client.get('/api/graph').json()
    assert not any(e['source_node']==record['id'] and e['target_node']==f"service:{service['id']}" for e in graph['edges'])


def test_enabled_omission_and_record_id_stability():
    a=client.post('/api/adguard/rewrites',json={'domain':'A.home.arpa','answer':'192.0.2.4'}).json()
    b=client.get('/api/adguard/rewrites').json()['rewrites']
    found=next(x for x in b if x['domain']=='a.home.arpa')
    assert a['id']==found['id'] and found['enabled'] is None


def test_ownership_survives_new_app_client_and_failed_upstream_delete():
    created=client.post('/api/adguard/rewrites',json={'domain':'persistent.home.arpa','answer':'192.0.2.90'}).json()
    restarted=TestClient(main.app)
    assert next(x for x in restarted.get('/api/adguard/rewrites').json()['rewrites'] if x['id']==created['id'])['managed_by_homelab_manager'] is True
    class DeleteFails(AdGuardAdapter):
        def delete(self,*args):raise AdGuardUnavailable('secret transport data')
    copy=DeleteFails('mock');copy._mock_records=[dict(x) for x in main.app.state.adguard_adapter._mock_records]
    main.app.state.adguard_adapter=copy
    response=client.delete('/api/adguard/rewrites/'+created['id'])
    with main.db() as con:owners=con.execute('SELECT id FROM adguard_managed_rewrites').fetchall()
    assert response.status_code==502 and 'secret transport data' not in response.text and len(owners)==1
