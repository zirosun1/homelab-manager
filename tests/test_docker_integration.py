"""Opt-in tests against the local Compose Docker Socket Proxy profile.

Run after `DOCKER_MODE=real docker compose --profile docker-proxy --profile docker-tests up -d`.
Set DOCKER_INTEGRATION=1 to enable these tests.
"""
import json
import os
import subprocess
import time
import httpx
import pytest

pytestmark=pytest.mark.skipif(os.getenv('DOCKER_INTEGRATION')!='1',reason='requires local Docker proxy and disposable compose fixtures')
BASE=os.getenv('HOMELAB_BASE_URL','http://127.0.0.1:8000')

def docker_compose(*args):
    return subprocess.run(['docker','compose','--profile','docker-proxy','--profile','docker-tests',*args],check=True,capture_output=True,text=True)

def wait_for_recovery(timeout=15):
    until=time.time()+timeout
    while time.time()<until:
        try:
            response=httpx.get(BASE+'/api/docker/containers',timeout=2)
            if response.status_code==200: return response.json()
        except httpx.HTTPError: pass
        time.sleep(.25)
    pytest.fail('Docker proxy did not recover before timeout')

def test_real_containers_networks_and_details():
    r=httpx.get(BASE+'/api/docker/containers',timeout=10); assert r.status_code==200,r.text
    rows=r.json(); names={x['name']:x for x in rows}
    assert 'homelab-manager-homelab-manager-1' in names
    assert 'homelab-manager-docker-test-running-1' in names
    assert names['homelab-manager-docker-test-running-1']['state']=='running'
    assert 'homelab-manager-docker-test-stopped-1' in names
    assert names['homelab-manager-docker-test-stopped-1']['state']=='exited'
    detail=httpx.get(BASE+'/api/docker/containers/'+names['homelab-manager-docker-test-running-1']['id'],timeout=10)
    assert detail.status_code==200 and detail.json()['restart_policy']=='no'
    assert 'Env' not in detail.text
    networks=httpx.get(BASE+'/api/docker/networks',timeout=10); assert networks.status_code==200
    test_network=next(n for n in networks.json() if n['name']=='homelab-manager_docker-test-net')
    assert test_network['driver']=='bridge'
    assert 'homelab-manager-docker-test-running-1' in {x['name'] for x in test_network['containers']}

def test_container_state_refresh_after_stop_and_start():
    name='homelab-manager-docker-test-running-1'
    docker_compose('stop','docker-test-running')
    rows=wait_for_recovery(); assert next(x for x in rows if x['name']==name)['state']=='exited'
    docker_compose('start','docker-test-running')
    rows=wait_for_recovery(); assert next(x for x in rows if x['name']==name)['state']=='running'

def test_proxy_unavailable_then_recovers():
    docker_compose('stop','docker-proxy')
    try:
        response=httpx.get(BASE+'/api/docker/containers',timeout=8)
        assert response.status_code==502
    finally:
        docker_compose('start','docker-proxy')
    rows=wait_for_recovery()
    assert any(x['name']=='homelab-manager-docker-proxy-1' for x in rows)

def test_sse_receives_real_docker_event():
    containers=httpx.get(BASE+'/api/docker/containers',timeout=10).json()
    target=next(x['id'] for x in containers if x['name']=='homelab-manager-docker-test-running-1')
    with httpx.stream('GET',BASE+'/api/docker/events',timeout=httpx.Timeout(connect=5,read=8,write=5,pool=5)) as response:
        assert response.status_code==200
        docker_compose('restart','docker-test-running')
        event_name=None; data=None; received=[]
        for line in response.iter_lines():
            if line.startswith('event: '): event_name=line[7:]
            elif line.startswith('data: '): data=line[6:]
            elif not line and event_name=='docker' and data:
                event=json.loads(data); received.append(event)
                if event.get('id','').startswith(target) and event.get('action') in {'die','start'}:
                    break
                event_name=data=None
        assert any(x.get('id','').startswith(target) and x['action'] in {'die','start'} for x in received), received

def test_graph_reads_real_docker_and_manual_edge_survives_app_restart():
    graph=httpx.get(BASE+'/api/graph',timeout=15); assert graph.status_code==200,graph.text
    doc=graph.json(); names={n['name']:n for n in doc['nodes'] if n['type']=='docker_container'}
    app_node=names.get('homelab-manager-homelab-manager-1')
    fixture=names.get('homelab-manager-docker-test-running-1')
    assert app_node and fixture
    engine=next(n for n in doc['nodes'] if n['type']=='host')
    assert any(n['type']=='docker_network' and n['name']=='homelab-manager_docker-test-net' for n in doc['nodes'])
    body={'source_node':fixture['id'],'target_node':engine['id'],'type':'runs_on','confidence':'weak','evidence':['local Docker integration persistence probe']}
    created=httpx.post(BASE+'/api/graph/manual-relationships',json=body,timeout=10)
    if created.status_code==409:
        saved=next(x for x in httpx.get(BASE+'/api/graph/manual-relationships',timeout=10).json() if x['source_node']==fixture['id'] and x['target_node']==engine['id'] and x['type']=='runs_on')
    else:
        assert created.status_code==201,created.text
        saved=created.json()
    docker_compose('restart','homelab-manager')
    until=time.time()+30
    restored=False
    while time.time()<until:
        try:
            response=httpx.get(BASE+'/api/graph/manual-relationships',timeout=3)
            if response.status_code==200 and any(x['id']==saved['id'] for x in response.json()):
                restored=True;break
        except httpx.HTTPError:pass
        time.sleep(.5)
    assert restored,'manual graph relationship did not survive Compose restart'
    persisted=httpx.get(BASE+'/api/graph',timeout=10).json()
    assert any(e['id']==saved['id'] and e['manual'] and e['evidence_source']=='operator_assertion' for e in persisted['edges'])
    removed=httpx.delete(BASE+'/api/graph/manual-relationships/'+saved['id'],timeout=10)
    assert removed.status_code==200
