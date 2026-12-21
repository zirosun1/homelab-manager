import time
import pytest
from app.graph_service import GraphService
from app.npm_adapter import NPMAdapter


class SyntheticDocker:
    mode='mock'
    engine_id='perf'
    def __init__(self,count):
        self.rows=[]
        for i in range(count):
            name=f'container-{i}'
            self.rows.append({'Id':f'id-{i}','Names':[f'/{name}'],'Image':'test:latest','State':'running','Ports':[],'NetworkSettings':{'Networks':{'perf-net':{'IPAddress':f'172.24.{i//250}.{i%250+1}'}}}})
        self.network_rows=[{'Id':'net-id','Name':'perf-net','Driver':'bridge','IPAM':{'Config':[]}}]
    def containers(self):return self.rows
    def networks(self):return self.network_rows
    def container(self,cid):
        row=next(row for row in self.rows if row['Id']==cid)
        network=row['NetworkSettings']['Networks']['perf-net']
        return {'NetworkSettings':{'Networks':{'perf-net':{'IPAddress':network['IPAddress'],'Aliases':[row['Names'][0].lstrip('/')]}},'Ports':{}},'Config':{'Image':'test:latest'},'State':{'StartedAt':'2035-01-01T00:00:00Z'},'HostConfig':{'RestartPolicy':{'Name':'no'}}}


@pytest.mark.parametrize('count',[20,100,300,1000])
def test_graph_build_scales_with_synthetic_docker_inventory(count):
    service=GraphService(SyntheticDocker(count),NPMAdapter('mock'),lambda:[])
    started=time.perf_counter();graph=service.build();elapsed=time.perf_counter()-started
    assert sum(node.type=='docker_container' for node in graph.nodes)==count
    assert sum(node.type=='docker_network' for node in graph.nodes)==1
    assert sum(edge.type=='runs_on' for edge in graph.edges)==count
    assert sum(edge.type=='connected_to' for edge in graph.edges)==count
    print(f'graph-build-benchmark containers={count} total_edges={len(graph.edges)} elapsed_ms={(elapsed*1000):.3f}')
    assert elapsed<5.0, f'Graph construction exceeded broad 5s safety bound: {elapsed:.3f}s for {count} containers'
