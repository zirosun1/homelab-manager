"""Opt-in NPM read integration tests. They never create or change NPM objects."""
import os
import pytest
from app.npm_adapter import NPMAdapter

enabled=os.getenv('NPM_INTEGRATION')=='1'
pytestmark=pytest.mark.skipif(not enabled,reason='requires explicitly configured NPM integration environment')

def test_real_npm_read_endpoints():
    client=NPMAdapter('real',os.environ['NPM_BASE_URL'],os.environ['NPM_EMAIL'],os.environ['NPM_PASSWORD'])
    hosts=client.proxy_hosts()
    assert all(isinstance(x,dict) and 'id' in x for x in hosts)
    if hosts:
        detail=client.proxy_host(hosts[0]['id'])
        assert detail['id']==hosts[0]['id']
    assert all(isinstance(x,dict) for x in client.redirection_hosts())
    assert all(isinstance(x,dict) for x in client.dead_hosts())
    assert all('certificate_key' not in str(x) for x in client.certificates())
