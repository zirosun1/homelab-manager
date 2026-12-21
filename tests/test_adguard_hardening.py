from concurrent.futures import ThreadPoolExecutor
import httpx
import pytest
from fastapi.testclient import TestClient
from app import main
from app.adguard_adapter import (
    AdGuardAdapter, AdGuardAuthenticationError, AdGuardUnavailable,
    AdGuardInvalidResponse, AdGuardConflict, AdGuardNotFound, AdGuardRateLimited,
    normalize_record,
)

client=TestClient(main.app)

@pytest.fixture(autouse=True)
def isolated(monkeypatch,tmp_path):
    monkeypatch.setattr(main,'DB_PATH',str(tmp_path/'hardening.sqlite'))
    monkeypatch.setattr(main.app.state,'adguard_adapter',AdGuardAdapter('mock'))


def test_normalize_record_dns_boundaries_and_canonicalization():
    assert normalize_record('NAS.Home.ARPA.','192.0.2.10.')['domain']=='nas.home.arpa'
    assert normalize_record('bücher.home.arpa.','xn--bcher-kva.home.arpa.')['answer']=='xn--bcher-kva.home.arpa'
    assert normalize_record('*.home.arpa','2001:0db8::1')['record_type']=='AAAA'
    assert normalize_record('x.home.arpa','2001:0db8::1')['answer']=='2001:db8::1'
    assert normalize_record('x.home.arpa','target.home.arpa.')['record_type']=='CNAME'
    max_name='.'.join(['a'*63,'b'*63,'c'*63,'d'*61])
    assert len(normalize_record(max_name,'192.0.2.1')['domain'])==253
    with pytest.raises(ValueError):normalize_record('a'*64+'.home.arpa','192.0.2.1')
    with pytest.raises(ValueError):normalize_record('a..home.arpa','192.0.2.1')
    with pytest.raises(ValueError):normalize_record('a.home.arpa..','192.0.2.1')
    with pytest.raises(ValueError):normalize_record('*.bad..home.arpa','192.0.2.1')
    with pytest.raises(ValueError):normalize_record('a!'+'home.arpa','192.0.2.1')
    with pytest.raises(ValueError):normalize_record('a.home.arpa','999.1.1.1')
    with pytest.raises(ValueError):normalize_record('a.home.arpa','2001::xyz')
    with pytest.raises(ValueError):normalize_record('a.home.arpa','bad..target')
    with pytest.raises(ValueError):normalize_record('a.home.arpa','bad_label.home.arpa')
    with pytest.raises(ValueError):normalize_record('192.0.2.1','192.0.2.2')
    too_long='.'.join(['a'*63,'b'*63,'c'*63,'d'*62])
    with pytest.raises(ValueError):normalize_record(too_long,'192.0.2.1')
    too_long_wild='*.'+'.'.join(['a'*63,'b'*63,'c'*63,'d'*61])
    with pytest.raises(ValueError):normalize_record(too_long_wild,'192.0.2.1')


@pytest.mark.parametrize('location',[
    'http://adguard.test/control/redirected',
    'http://attacker.test/steal',
    'https://adguard.test/control/secure',
])
def test_basic_auth_is_never_forwarded_across_redirects(location):
    requests=[]
    def handler(request):
        requests.append((str(request.url),request.headers.get('authorization')))
        return httpx.Response(302,headers={'Location':location})
    adapter=AdGuardAdapter('real','http://adguard.test','readonly','private',transport=httpx.MockTransport(handler))
    with pytest.raises(AdGuardUnavailable) as exc:adapter.list_rewrites()
    assert len(requests)==1 and requests[0][0]=='http://adguard.test/control/rewrite/list'
    assert 'private' not in str(exc.value) and 'attacker.test' not in str(exc.value)


def test_upstream_http_statuses_are_sanitized_and_classified():
    cases=[(401,AdGuardAuthenticationError),(403,AdGuardAuthenticationError),(404,AdGuardNotFound),(409,AdGuardConflict),(429,AdGuardRateLimited),(500,AdGuardUnavailable)]
    for status,expected in cases:
        adapter=AdGuardAdapter('real','http://adguard.test','u','p',transport=httpx.MockTransport(lambda req,s=status:httpx.Response(s,text='private upstream detail')))
        with pytest.raises(expected) as exc:adapter.list_rewrites()
        assert 'private upstream detail' not in str(exc.value)
    for response in (httpx.Response(200,content=b'{bad'),httpx.Response(200)):
        adapter=AdGuardAdapter('real','http://adguard.test','u','p',transport=httpx.MockTransport(lambda req,r=response:r))
        with pytest.raises(AdGuardInvalidResponse):adapter.list_rewrites()
    refused=AdGuardAdapter('real','http://adguard.test','u','p',transport=httpx.MockTransport(lambda req:(_ for _ in ()).throw(httpx.ConnectError('private detail'))))
    with pytest.raises(AdGuardUnavailable) as exc:refused.list_rewrites()
    assert 'private detail' not in str(exc.value)


def test_public_api_maps_upstream_failures_without_details():
    cases=[(401,502),(403,502),(404,404),(409,409),(429,429),(500,502)]
    for upstream,expected in cases:
        main.app.state.adguard_adapter=AdGuardAdapter('real','http://adguard.test','u','secret',transport=httpx.MockTransport(lambda req,s=upstream:httpx.Response(s,text='internal IP and secret')))
        response=client.get('/api/adguard/rewrites')
        assert response.status_code==expected
        assert 'internal IP' not in response.text and 'secret' not in response.text


def managed_record(domain='owned.home.arpa'):
    return client.post('/api/adguard/rewrites',json={'domain':domain,'answer':'192.0.2.20'}).json()


def owned_rows():
    with main.db() as con:return [dict(row) for row in con.execute('SELECT * FROM adguard_managed_rewrites')]


class UncertainAdapter(AdGuardAdapter):
    def __init__(self,when,operation):
        super().__init__('mock');self.when=when;self.operation=operation;self.write_calls=0
    def _after(self,operation,call):
        if self.operation!=operation:return call()
        self.write_calls+=1
        if self.when=='before':raise AdGuardUnavailable('lost response')
        result=call();raise AdGuardUnavailable('lost response after apply')
    def add(self,*args):return self._after('add',lambda:super(UncertainAdapter,self).add(*args))
    def update(self,*args):return self._after('update',lambda:super(UncertainAdapter,self).update(*args))
    def delete(self,*args):return self._after('delete',lambda:super(UncertainAdapter,self).delete(*args))


def test_create_timeout_before_apply_is_not_retried_or_owned():
    adapter=UncertainAdapter('before','add');main.app.state.adguard_adapter=adapter
    response=client.post('/api/adguard/rewrites',json={'domain':'uncertain.home.arpa','answer':'192.0.2.88'})
    assert response.status_code==502 and 'verify the rewrite state' in response.json()['detail'] and adapter.write_calls==1
    assert not owned_rows() and not any(x['domain']=='uncertain.home.arpa' for x in adapter.list_rewrites())


def test_create_timeout_after_apply_is_reconciled_and_owned():
    adapter=UncertainAdapter('after','add');main.app.state.adguard_adapter=adapter
    response=client.post('/api/adguard/rewrites',json={'domain':'uncertain.home.arpa','answer':'192.0.2.88'})
    assert response.status_code==201 and response.json()['managed_by_homelab_manager'] is True and adapter.write_calls==1
    assert len(owned_rows())==1


def test_unavailable_reconciliation_keeps_create_unowned():
    class CannotVerify(AdGuardAdapter):
        def __init__(self):super().__init__('mock');self.calls=0
        def add(self,*args):raise AdGuardUnavailable('write timeout')
        def list_rewrites(self):
            self.calls+=1
            if self.calls>1:raise AdGuardUnavailable('private verify failure')
            return super().list_rewrites()
    main.app.state.adguard_adapter=CannotVerify()
    response=client.post('/api/adguard/rewrites',json={'domain':'uncertain.home.arpa','answer':'192.0.2.88'})
    assert response.status_code==503 and 'private verify failure' not in response.text and not owned_rows()


def test_update_timeout_after_apply_reconciles_and_updates_ownership_atomically():
    initial=managed_record();adapter=UncertainAdapter('after','update');adapter._mock_records=[dict(x) for x in main.app.state.adguard_adapter._mock_records];main.app.state.adguard_adapter=adapter
    response=client.put('/api/adguard/rewrites/'+initial['id'],json={'domain':'renamed.home.arpa','answer':'192.0.2.21'})
    assert response.status_code==200 and response.json()['managed_by_homelab_manager'] is True
    rows=owned_rows();assert len(rows)==1 and rows[0]['id']==response.json()['id'] and rows[0]['domain']=='renamed.home.arpa'


def test_delete_timeout_after_apply_confirms_and_removes_ownership():
    initial=managed_record();adapter=UncertainAdapter('after','delete');adapter._mock_records=[dict(x) for x in main.app.state.adguard_adapter._mock_records];main.app.state.adguard_adapter=adapter
    response=client.delete('/api/adguard/rewrites/'+initial['id'])
    assert response.status_code==200 and not owned_rows()


def test_delete_timeout_before_apply_preserves_ownership():
    initial=managed_record();adapter=UncertainAdapter('before','delete');adapter._mock_records=[dict(x) for x in main.app.state.adguard_adapter._mock_records];main.app.state.adguard_adapter=adapter
    response=client.delete('/api/adguard/rewrites/'+initial['id'])
    assert response.status_code==502 and len(owned_rows())==1


def test_update_timeout_before_apply_preserves_original_ownership():
    initial=managed_record();adapter=UncertainAdapter('before','update');adapter._mock_records=[dict(x) for x in main.app.state.adguard_adapter._mock_records];main.app.state.adguard_adapter=adapter
    response=client.put('/api/adguard/rewrites/'+initial['id'],json={'domain':'different.home.arpa','answer':'192.0.2.21'})
    assert response.status_code==502 and adapter.write_calls==1
    rows=owned_rows();assert len(rows)==1 and rows[0]['id']==initial['id']


def test_delete_reconciliation_unavailable_preserves_ownership():
    initial=managed_record()
    class CannotVerifyDelete(AdGuardAdapter):
        def __init__(self):super().__init__('mock');self._mock_records=[dict(x) for x in main.app.state.adguard_adapter._mock_records];self.reads=0
        def delete(self,*args):raise AdGuardUnavailable('write timeout')
        def list_rewrites(self):
            self.reads+=1
            if self.reads>1:raise AdGuardUnavailable('reconcile transport detail')
            return super().list_rewrites()
    main.app.state.adguard_adapter=CannotVerifyDelete()
    response=client.delete('/api/adguard/rewrites/'+initial['id'])
    assert response.status_code==503 and 'reconcile transport detail' not in response.text and len(owned_rows())==1


def test_concurrent_duplicate_creates_are_serialized():
    def create():
        with TestClient(main.app) as parallel_client:
            return parallel_client.post('/api/adguard/rewrites',json={'domain':'race.home.arpa','answer':'192.0.2.78'}).status_code
    with ThreadPoolExecutor(max_workers=2) as pool:statuses=list(pool.map(lambda _:create(),range(2)))
    assert sorted(statuses)==[201,409]
    assert len([x for x in main.app.state.adguard_adapter.list_rewrites() if x['domain']=='race.home.arpa'])==1


def test_concurrent_update_and_delete_leave_one_consistent_state():
    initial=client.post('/api/adguard/rewrites',json={'domain':'race-update.home.arpa','answer':'192.0.2.79'}).json()
    def update():
        with TestClient(main.app) as parallel_client:
            return parallel_client.put('/api/adguard/rewrites/'+initial['id'],json={'domain':'race-renamed.home.arpa','answer':'192.0.2.80'}).status_code
    def delete():
        with TestClient(main.app) as parallel_client:
            return parallel_client.delete('/api/adguard/rewrites/'+initial['id']).status_code
    with ThreadPoolExecutor(max_workers=2) as pool:statuses=[pool.submit(update),pool.submit(delete)]
    result=sorted(task.result() for task in statuses)
    assert result==[200,404]
    records=main.app.state.adguard_adapter.list_rewrites()
    owned=owned_rows()
    if any(x['domain']=='race-renamed.home.arpa' for x in records):
        assert len(owned)==1 and owned[0]['domain']=='race-renamed.home.arpa'
    else:
        assert not owned and not any(x['domain']=='race-update.home.arpa' for x in records)


def test_external_change_or_delete_does_not_mutate_unknown_record():
    initial=managed_record();adapter=main.app.state.adguard_adapter
    adapter.delete(initial['domain'],initial['answer'])
    response=client.put('/api/adguard/rewrites/'+initial['id'],json={'domain':'new.home.arpa','answer':'192.0.2.22'})
    assert response.status_code==404 and not owned_rows()
    assert not any(x['domain']=='new.home.arpa' for x in adapter.list_rewrites())
