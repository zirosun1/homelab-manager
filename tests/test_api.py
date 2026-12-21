import pytest
from fastapi.testclient import TestClient
from app import main
client=TestClient(main.app)

@pytest.fixture(autouse=True)
def isolated_database(tmp_path,monkeypatch):
    monkeypatch.setattr(main,'DB_PATH',str(tmp_path/'api.sqlite'))
def test_dashboard_and_discovery():
    assert client.get('/api/health').json()['status']=='ok'
    rows=client.get('/api/docker/containers').json()
    assert len(rows)==2 and rows[0]['name']=='homepage' and rows[0]['state']=='running'
    assert 'example' in rows[0]['labels']
    network=client.get('/api/docker/networks').json()[0]
    assert network['name']=='homelab-manager-net' and network['driver']=='bridge'
    assert network['subnets'][0]['subnet']=='172.16.22.0/24'
    detail=client.get('/api/docker/containers/mock-a1').json()
    assert detail['name']=='homepage' and detail['restart_policy']=='unless-stopped'
    assert 'Env' not in detail and 'EXAMPLE=omitted' not in str(detail)
    assert client.get('/api/docker/containers/no-such-container').status_code==404
def test_service_crud_and_unavailable_health():
    r=client.post('/api/services',json={'name':'Dead','url':'http://127.0.0.1:1'}); assert r.status_code==200
    sid=r.json()['id']; assert client.get('/api/services').json()[0]['name']=='Dead'
    h=client.post('/api/health/check').json(); assert h[0]['ok'] is False
    assert client.put(f'/api/services/{sid}',json={'name':'Updated','url':'http://127.0.0.1:1'}).json()['name']=='Updated'
    assert client.delete(f'/api/services/{sid}').json()['deleted'] is True
    assert client.put('/api/services/999',json={'name':'X','url':'http://x'}).status_code==404
def test_npm_mock(): assert client.get('/api/npm/proxy-hosts').json()['mode']=='mock'
def test_invalid_service_requests():
    assert client.post('/api/services',json={'name':'','url':'http://valid.example'}).status_code==422
    assert client.post('/api/services',json={'name':'Bad URL','url':'file:///etc/passwd'}).status_code==422
    assert client.post('/api/services',json={'name':'Credential URL','url':'http://user:pass@example.com'}).status_code==422
    assert client.get('/api/services/not-an-id').status_code==405
def test_npm_mock_proxy_filters_and_local_link():
    response=client.get('/api/npm/proxy-hosts'); assert response.status_code==200
    payload=response.json(); host=payload['proxy_hosts'][0]
    assert host['domain_names']==['homepage.example.test'] and host['certificate_status']=='valid'
    assert host['correlation']['container']['name']=='homepage'
    assert host['correlation']['confidence_label']!='high' or 'service_catalog_container' in host['correlation']['evidence']
    assert client.get('/api/npm/redirection-hosts').json()[0]['forward_http_code']==301
    assert client.get('/api/npm/dead-hosts').json()[0]['enabled'] is False
    assert 'certificate_key' not in str(client.get('/api/npm/certificates').json())
    service=client.post('/api/services',json={'name':'Homepage','url':'http://homepage:3000','container':'homepage'}).json()
    link=client.put('/api/npm/proxy-hosts/101/link',json={'service_id':service['id'],'container_id':'mock-a1'})
    assert link.status_code==200 and link.json()['saved'] is True
    linked=client.get('/api/npm/proxy-hosts').json()['proxy_hosts'][0]['correlation']
    assert linked['confidence_label']=='manual' and linked['service']['id']==service['id']
    assert client.put('/api/npm/proxy-hosts/101/link',json={'service_id':999}).status_code==404
    assert client.get('/api/npm/proxy-hosts/404').status_code==404
