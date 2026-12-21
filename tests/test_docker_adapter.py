import json
import httpx
import pytest
from app.docker_adapter import DockerAdapter, DockerAPIError, DockerNotFound

def test_real_adapter_uses_get_only_for_discovery_and_detail():
    calls=[]
    def handler(request):
        calls.append((request.method,request.url.path,request.url.query))
        if request.url.path=='/containers/json': return httpx.Response(200,json=[{'Id':'abc','Names':['/test']}])
        if request.url.path=='/containers/abc/json': return httpx.Response(200,json={'Id':'abc','Config':{'Env':['SECRET=x']}})
        if request.url.path=='/networks': return httpx.Response(200,json=[])
        return httpx.Response(404)
    adapter=DockerAdapter('real','http://proxy:2375',transport=httpx.MockTransport(handler))
    assert adapter.containers()[0]['Id']=='abc'
    assert adapter.container('abc')['Config']['Env']==['SECRET=x']
    assert adapter.networks()==[]
    assert calls and all(method=='GET' for method,_,_ in calls)
    assert calls[0][2]==b'all=1'

def test_adapter_rejects_unix_socket_and_invalid_mode():
    with pytest.raises(ValueError): DockerAdapter('real','unix:///var/run/docker.sock')
    with pytest.raises(ValueError): DockerAdapter('write','http://proxy:2375')

def test_adapter_reports_unavailable_and_not_found_without_upstream_body():
    def unavailable(request): return httpx.Response(503,text='private proxy details')
    adapter=DockerAdapter('real','http://proxy',transport=httpx.MockTransport(unavailable))
    with pytest.raises(DockerAPIError,match='Docker API unavailable') as error: adapter.containers()
    assert 'private proxy details' not in str(error.value)
    def missing(request): return httpx.Response(404)
    adapter=DockerAdapter('real','http://proxy',transport=httpx.MockTransport(missing))
    with pytest.raises(DockerNotFound): adapter.container('missing')

def test_event_adapter_filters_events_and_secrets():
    lines=[
      {'Type':'container','Action':'start','id':'abc','from':'alpine','Actor':{'Attributes':{'token':'secret'}}},
      {'Type':'container','Action':'exec_create','id':'abc'},
      {'Type':'network','Action':'connect','id':'net-1'}]
    body='\n'.join(json.dumps(row) for row in lines)+'\n'
    def events(request):
        assert request.method=='GET' and request.url.path=='/events'
        return httpx.Response(200,content=body)
    adapter=DockerAdapter('real','http://proxy',transport=httpx.MockTransport(events))
    received=list(adapter.events())
    assert received[0]=={'type':'status','status':'connected'}
    assert [x['action'] for x in received[1:]]==['start','connect']
    assert 'Actor' not in str(received) and 'secret' not in str(received)
