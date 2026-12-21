from datetime import datetime,timezone,timedelta
import json
import httpx
import pytest
from app.npm_adapter import NPMAdapter,NPMAuthenticationError,NPMInvalidResponse,NPMUnavailable,NPMNotFound

def test_mock_adapter_lists_detail_redirects_dead_and_safe_certificates():
    client=NPMAdapter('mock')
    host=client.proxy_hosts()[0]
    assert host['forward_host']=='homepage'
    assert client.proxy_host(host['id'])['domain_names']==['homepage.example.test']
    with pytest.raises(NPMNotFound): client.proxy_host(404)
    assert client.redirection_hosts()[0]['forward_http_code']==301
    assert client.dead_hosts()[0]['enabled'] is False
    assert 'certificate_key' not in str(client.certificates())

def test_real_api_auth_and_read_routes_use_expected_methods_and_paths():
    calls=[]
    expires=(datetime.now(timezone.utc)+timedelta(hours=1)).isoformat()
    payloads={'/api/nginx/proxy-hosts':[{'id':1}],'/api/nginx/proxy-hosts/1':{'id':1},'/api/nginx/redirection-hosts':[],'/api/nginx/dead-hosts':[],'/api/nginx/certificates':[{'id':7,'expires_on':'2099-01-01T00:00:00Z','meta':{'certificate_key':'do-not-leak','dns_challenge':False}}]}
    def handler(req):
        calls.append((req.method,req.url.path,req.url.query,req.headers.get('authorization')))
        if req.url.path=='/api/tokens':
            assert req.method=='POST' and json.loads(req.content)=={'identity':'test@example.invalid','secret':'test-secret'}
            return httpx.Response(200,json={'token':'test-access-token','expires':expires})
        return httpx.Response(200,json=payloads[req.url.path])
    client=NPMAdapter('real','http://npm:81','test@example.invalid','test-secret',transport=httpx.MockTransport(handler))
    assert client.proxy_hosts()==[{'id':1}]
    assert client.proxy_host(1)=={'id':1}
    assert client.redirection_hosts()==[] and client.dead_hosts()==[]
    cert=client.certificates()[0]
    assert cert['meta']=={'dns_challenge':False}
    assert all(method=='GET' for method,path,_,_ in calls if path!='/api/tokens')
    assert sum(path=='/api/tokens' for _,path,_,_ in calls)==1
    assert all(auth=='Bearer test-access-token' for method,path,_,auth in calls if path!='/api/tokens')
    assert 'test-access-token' not in str(cert)

def test_rejected_credentials_and_invalid_token_response():
    def rejected(req): return httpx.Response(401,json={'message':'bad credentials'})
    client=NPMAdapter('real','http://npm','identity','wrong',transport=httpx.MockTransport(rejected))
    with pytest.raises(NPMAuthenticationError,match='credentials were rejected'): client.proxy_hosts()
    def malformed(req): return httpx.Response(200,json={'token':'missing-expiration'})
    client=NPMAdapter('real','http://npm','identity','secret',transport=httpx.MockTransport(malformed))
    with pytest.raises(NPMInvalidResponse,match='expiration'): client.proxy_hosts()
    def challenge(req): return httpx.Response(200,json={'requires_2fa':True,'challenge_token':'not-returned'})
    client=NPMAdapter('real','http://npm','identity','secret',transport=httpx.MockTransport(challenge))
    with pytest.raises(NPMAuthenticationError,match='requires 2FA'): client.proxy_hosts()

def test_expired_or_rejected_token_reauthenticates_once():
    auth_count=0; get_count=0
    future=(datetime.now(timezone.utc)+timedelta(hours=1)).isoformat()
    def handler(req):
        nonlocal auth_count,get_count
        if req.url.path=='/api/tokens':
            auth_count+=1
            return httpx.Response(200,json={'token':f'token-{auth_count}','expires':future})
        get_count+=1
        if req.headers.get('authorization')=='Bearer token-1': return httpx.Response(401)
        return httpx.Response(200,json=[])
    client=NPMAdapter('real','http://npm','identity','secret',transport=httpx.MockTransport(handler))
    assert client.proxy_hosts()==[]
    assert (auth_count,get_count)==(2,2)

def test_expired_by_time_reauthenticates_before_get():
    auth_count=0
    past=(datetime.now(timezone.utc)-timedelta(seconds=5)).isoformat()
    def handler(req):
        nonlocal auth_count
        if req.url.path=='/api/tokens':
            auth_count+=1
            return httpx.Response(200,json={'token':f'token-{auth_count}','expires':past})
        return httpx.Response(200,json=[])
    client=NPMAdapter('real','http://npm','identity','secret',transport=httpx.MockTransport(handler))
    assert client.proxy_hosts()==[] and client.proxy_hosts()==[]
    assert auth_count==2

def test_timeout_and_invalid_api_shape_are_normalized():
    def timeout(req): raise httpx.ReadTimeout('contains no credential')
    client=NPMAdapter('real','http://npm','identity','secret',transport=httpx.MockTransport(lambda req:httpx.Response(200,json={'token':'x','expires':(datetime.now(timezone.utc)+timedelta(hours=1)).isoformat()}) if req.url.path.endswith('/tokens') else timeout(req)))
    with pytest.raises(NPMUnavailable,match='timed out'): client.proxy_hosts()
    expires=(datetime.now(timezone.utc)+timedelta(hours=1)).isoformat()
    def malformed(req): return httpx.Response(200,json={'token':'x','expires':expires}) if req.url.path.endswith('/tokens') else httpx.Response(200,json={'oops':'not a list'})
    client=NPMAdapter('real','http://npm','identity','secret',transport=httpx.MockTransport(malformed))
    with pytest.raises(NPMInvalidResponse,match='array'): client.proxy_hosts()
