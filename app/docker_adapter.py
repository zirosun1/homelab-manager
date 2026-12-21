"""Read-only Docker Engine adapter. The application only issues GET requests."""
from __future__ import annotations
import json
import re
from collections.abc import Iterator
from urllib.parse import quote
import httpx

EVENT_ACTIONS = {'start', 'stop', 'die', 'create', 'destroy', 'connect', 'disconnect'}

class DockerAPIError(RuntimeError):
    pass

class DockerNotFound(DockerAPIError):
    pass

class DockerAdapter:
    def __init__(self, mode: str = 'mock', base_url: str = 'http://docker-proxy:2375', timeout: float = 4.0, transport=None, engine_id: str = 'local'):
        mode = mode.lower().strip()
        if mode not in {'mock', 'real'}:
            raise ValueError('DOCKER_MODE must be mock or real')
        if not base_url.startswith(('http://', 'https://')):
            raise ValueError('Docker API URL must use HTTP(S); Unix socket access is not supported')
        engine_id=str(engine_id).strip()
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}',engine_id):
            raise ValueError('Docker engine_id must be a stable 1-64 character identifier')
        self.mode, self.base_url, self.timeout = mode, base_url.rstrip('/'), timeout
        self.engine_id=engine_id
        self.transport = transport

    def _request(self, path: str):
        try:
            with httpx.Client(timeout=self.timeout, transport=self.transport) as client:
                response = client.get(self.base_url + path)
                if response.status_code == 404:
                    raise DockerNotFound('Docker resource not found')
                response.raise_for_status()
                return response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise DockerAPIError('Docker API unavailable or returned invalid data') from exc

    def containers(self):
        if self.mode == 'mock':
            return [dict(row) for row in MOCK_CONTAINERS]
        return self._request('/containers/json?all=1')

    def container(self, container_id: str):
        if self.mode == 'mock':
            found = next((x for x in MOCK_CONTAINERS if x['Id'].startswith(container_id) or x['Names'][0].lstrip('/') == container_id), None)
            if found is None:
                raise DockerNotFound('Container not found')
            return mock_inspect(found)
        return self._request('/containers/' + quote(container_id, safe='') + '/json')

    def networks(self):
        if self.mode == 'mock':
            return MOCK_NETWORKS
        return self._request('/networks')

    def events(self) -> Iterator[dict]:
        """Yield only allow-listed lifecycle/network events. Caller reconnects after failures."""
        if self.mode == 'mock':
            yield from MOCK_EVENTS
            return
        filters = json.dumps({'type': ['container', 'network'], 'event': sorted(EVENT_ACTIONS)}, separators=(',', ':'))
        try:
            with httpx.Client(timeout=None, transport=self.transport) as client:
                with client.stream('GET', self.base_url + '/events', params={'filters': filters}, timeout=None) as response:
                    response.raise_for_status()
                    yield {'type':'status','status':'connected'}
                    for line in response.iter_lines():
                        if not line:
                            continue
                        try:
                            raw = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        action = raw.get('Action') or raw.get('status') or ''
                        kind = raw.get('Type') or raw.get('type') or ''
                        if action in EVENT_ACTIONS and kind in {'container', 'network'}:
                            actor = raw.get('Actor') or {}
                            yield {'type': kind, 'action': action, 'id': raw.get('id') or actor.get('ID', ''), 'from': raw.get('from', ''), 'time': raw.get('time') or raw.get('timeNano')}
        except httpx.HTTPError as exc:
            raise DockerAPIError('Docker events stream unavailable') from exc

MOCK_CONTAINERS = [
 {'Id':'mock-a1','Names':['/homepage'],'Image':'ghcr.io/gethomepage/homepage:latest','State':'running','Status':'Up 3 days','Created':1766000000,'Ports':[{'IP':'0.0.0.0','PublicPort':3000,'PrivatePort':3000,'Type':'tcp'}],'Labels':{'com.docker.compose.service':'homepage','example':'safe'},'NetworkSettings':{'Networks':{'homelab-manager-net':{'IPAddress':'172.16.22.10'}}}},
 {'Id':'mock-b2','Names':['/adguard-home'],'Image':'adguard/adguardhome:latest','State':'exited','Status':'Exited (0) 2 hours ago','Created':1765990000,'Ports':[],'Labels':{'com.docker.compose.service':'adguard'},'NetworkSettings':{'Networks':{}}}
]
MOCK_NETWORKS = [{'Name':'homelab-manager-net','Id':'mock-net','Driver':'bridge','IPAM':{'Config':[{'Subnet':'172.16.22.0/24','Gateway':'172.16.22.1'}]},'Containers':{'mock-a1':{'Name':'homepage','IPv4Address':'172.16.22.10/24'}}}]
MOCK_EVENTS = [{'type':'container','action':'start','id':'mock-a1','from':'ghcr.io/gethomepage/homepage:latest','time':1766000000}]

def mock_inspect(row):
    nets={k:{**v,'Aliases':[row['Names'][0].lstrip('/'),row['Names'][0].lstrip('/').split('-')[0]]} for k,v in (row.get('NetworkSettings',{}).get('Networks') or {}).items()}
    ports={f"{p.get('PrivatePort')}/{p.get('Type','tcp')}":[{'HostIp':p.get('IP',''),'HostPort':str(p.get('PublicPort',''))}] for p in row.get('Ports',[]) if p.get('PublicPort')}
    network_settings={**row.get('NetworkSettings',{}),'Networks':nets,'Ports':ports}
    return {'Id':row['Id'],'Name':row['Names'][0],'Config':{'Image':row['Image'],'Labels':row.get('Labels',{}),'Env':['EXAMPLE=omitted']},'State':{'Status':row['State'],'Running':row['State']=='running','StartedAt':'2026-12-18T12:00:00Z' if row['State']=='running' else '0001-01-01T00:00:00Z'},'Created':'2026-12-18T12:00:00Z','HostConfig':{'RestartPolicy':{'Name':'unless-stopped','MaximumRetryCount':0}},'NetworkSettings':network_settings,'Mounts':[],'Ports':row.get('Ports',[])}
