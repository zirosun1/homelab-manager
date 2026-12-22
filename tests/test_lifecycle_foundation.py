from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
import sqlite3
import threading

import pytest

from app import database
from app.database import connect, migrate
from app.lifecycle import (
    LifecycleJournal, LifecycleOperationStep, OperationActor, OperationStatus,
    OwnershipState, StepStatus, validate_operation_transition,
    validate_step_transition,
)


def legacy_db(path):
    con=sqlite3.connect(path)
    con.executescript("""
    CREATE TABLE services (id INTEGER PRIMARY KEY, name TEXT NOT NULL, category TEXT NOT NULL DEFAULT 'Other', url TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', container TEXT NOT NULL DEFAULT '');
    CREATE TABLE npm_service_links (host_id TEXT PRIMARY KEY, service_id INTEGER, container_id TEXT, updated_on TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE adguard_managed_rewrites (id TEXT PRIMARY KEY, domain TEXT NOT NULL, answer TEXT NOT NULL, UNIQUE(domain,answer));
    CREATE TABLE graph_manual_relationships (id TEXT PRIMARY KEY, source_node TEXT NOT NULL, target_node TEXT NOT NULL, type TEXT NOT NULL, confidence TEXT NOT NULL, evidence TEXT NOT NULL, source_node_snapshot TEXT NOT NULL, target_node_snapshot TEXT NOT NULL, created_on TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_on TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(source_node,target_node,type));
    INSERT INTO services VALUES(8,'Keep','Other','http://keep.test','','');
    INSERT INTO npm_service_links(host_id,service_id,container_id) VALUES('51',8,'container-x');
    INSERT INTO adguard_managed_rewrites VALUES('dns-id','keep.home.arpa','192.0.2.8');
    INSERT INTO graph_manual_relationships(id,source_node,target_node,type,confidence,evidence,source_node_snapshot,target_node_snapshot) VALUES('edge-id','docker_container:old','host:docker-engine','runs_on','probable','operator note','{"id":"docker_container:old","metadata":{}}','{"id":"host:docker-engine","metadata":{}}');
    """)
    con.commit();con.close()


def test_migrates_existing_database_preserves_data_and_is_idempotent(tmp_path):
    path=str(tmp_path/'legacy.sqlite');legacy_db(path)
    assert migrate(path,'local')==3
    assert migrate(path,'local')==3
    con=connect(path)
    try:
        assert con.execute('PRAGMA foreign_keys').fetchone()[0]==1
        assert con.execute('PRAGMA user_version').fetchone()[0]==3
        assert [r[0] for r in con.execute('SELECT version FROM schema_migrations ORDER BY version')]==[1,2,3]
        assert con.execute('SELECT name FROM services WHERE id=8').fetchone()[0]=='Keep'
        assert con.execute('SELECT domain FROM adguard_managed_rewrites WHERE id="dns-id"').fetchone()[0]=='keep.home.arpa'
        assert con.execute('SELECT evidence_source FROM graph_manual_relationships WHERE id="edge-id"').fetchone()[0]=='operator_assertion'
        assert con.execute('SELECT source_node FROM graph_manual_relationships WHERE id="edge-id"').fetchone()[0]=='docker_container:local:old'
        assert con.execute('SELECT service_id FROM npm_service_links WHERE host_id="51"').fetchone()[0]==8
        assert con.execute('SELECT count(*) FROM lifecycle_operations').fetchone()[0]==0
    finally:con.close()
    assert (tmp_path/'legacy.sqlite.pre-migration-v3.bak').exists()



def test_concurrent_first_start_migrations_are_serialized(tmp_path):
    path=str(tmp_path/'concurrent.sqlite');legacy_db(path)
    with ThreadPoolExecutor(6) as pool:versions=list(pool.map(lambda _:migrate(path,'local'),range(6)))
    assert versions==[3]*6
    assert (tmp_path/'concurrent.sqlite.pre-migration-v3.bak').exists()

def test_failed_migration_rolls_back_schema_version_and_keeps_backup(tmp_path,monkeypatch):
    path=str(tmp_path/'legacy.sqlite');legacy_db(path)
    def fail(_con):
        _con.execute('CREATE TABLE transient_test (id INTEGER)')
        raise RuntimeError('migration failed')
    monkeypatch.setattr(database,'_v2',fail)
    with pytest.raises(RuntimeError,match='migration failed'):migrate(path)
    con=sqlite3.connect(path)
    try:
        assert con.execute('PRAGMA user_version').fetchone()[0]==0
        assert not con.execute("SELECT 1 FROM sqlite_master WHERE name='transient_test'").fetchone()
        assert con.execute('SELECT name FROM services WHERE id=8').fetchone()[0]=='Keep'
    finally:con.close()
    assert (tmp_path/'legacy.sqlite.pre-migration-v3.bak').exists()


def setup_journal(tmp_path):
    path=str(tmp_path/'journal.sqlite');migrate(path)
    return path,LifecycleJournal(lambda:connect(path))


def seeded(journal, actor=None, steps=None, key='request-1'):
    actor=actor or OperationActor(actor_id='operator:local',auth_method='test')
    pid=journal.create_preview(actor,{'service':{'name':'Internal mock'}},'a'*64,'v1',datetime.now(timezone.utc)+timedelta(minutes=5))
    step_list=steps or [LifecycleOperationStep(id='step-1',ordinal=0,resource_kind='internal_mock',action='record_test',ownership=OwnershipState.UNKNOWN)]
    op,created=journal.create_operation(actor,pid,None,{'name':'Internal mock'},key,step_list)
    return actor,pid,op,created


def test_idempotency_key_returns_single_operation(tmp_path):
    _,journal=setup_journal(tmp_path); actor,pid,op,_=seeded(journal)
    second,created=journal.create_operation(actor,pid,None,{'name':'Internal mock'},'request-1',[LifecycleOperationStep(id='other-step',ordinal=0,resource_kind='internal_mock',action='record_test',ownership=OwnershipState.UNKNOWN)])
    assert (second,created)==(op,False)
    with pytest.raises(ValueError,match='different request'):
        journal.create_operation(actor,pid,None,{'name':'Changed'},'request-1',[LifecycleOperationStep(id='third-step',ordinal=0,resource_kind='internal_mock',action='record_test',ownership=OwnershipState.UNKNOWN)])
    with pytest.raises(ValueError,match='different request|another actor'):
        journal.create_operation(OperationActor(actor_id='operator:other',auth_method='test'),pid,None,{},'request-1',[])


def test_two_workers_cannot_claim_same_step_and_fencing_rejects_stale_finish(tmp_path):
    _,journal=setup_journal(tmp_path); actor,_,op,_=seeded(journal)
    barrier=threading.Barrier(3)
    def claim(worker):
        barrier.wait();operation=journal.claim_operation(worker);return journal.claim_next_step(worker) if operation else None
    with ThreadPoolExecutor(2) as pool:
        futures=[pool.submit(claim,'worker-a'),pool.submit(claim,'worker-b')]
        barrier.wait(); results=[f.result() for f in futures]
    claimed=[r for r in results if r]
    assert len(claimed)==1 and claimed[0]['status']=='running'
    row=claimed[0]
    wrong='worker-b' if row['lease_owner']=='worker-a' else 'worker-a'
    assert journal.finish_step(row['id'],wrong,row['fencing_token'],StepStatus.SUCCEEDED) is False
    assert journal.finish_step(row['id'],row['lease_owner'],row['fencing_token'],StepStatus.SUCCEEDED,{'state':'mock-only'}) is True
    assert journal.audit(op)


def test_expired_lease_becomes_unknown_and_is_not_reclaimed(tmp_path,monkeypatch):
    _,journal=setup_journal(tmp_path);_,_,op,_=seeded(journal)
    fixed=datetime(2030,1,1,tzinfo=timezone.utc)
    monkeypatch.setattr('app.lifecycle.utcnow',lambda:fixed)
    operation=journal.claim_operation('worker-a',lease_seconds=1)
    step=journal.claim_next_step('worker-a',lease_seconds=1)
    monkeypatch.setattr('app.lifecycle.utcnow',lambda:fixed+timedelta(seconds=2))
    restarted=LifecycleJournal(lambda:connect(str(tmp_path/'journal.sqlite')))
    assert journal.finish_step(step['id'],'worker-a',step['fencing_token'],StepStatus.SUCCEEDED) is False
    assert restarted.claim_operation('worker-b',lease_seconds=10) is None
    with connect(str(tmp_path/'journal.sqlite')) as con:
        row=con.execute('SELECT status,error_code,attempt_count FROM lifecycle_operation_steps WHERE id=?',(step['id'],)).fetchone()
        operation=con.execute('SELECT status,needs_reconciliation FROM lifecycle_operations WHERE id=?',(op,)).fetchone()
    assert tuple(row)==('unknown','lease_expired_unknown',1)
    assert tuple(operation)==('needs_reconciliation',1)
    assert journal.claim_operation('worker-c') is None


def test_transition_guards_unknown_and_terminal_steps():
    validate_operation_transition(OperationStatus.APPLYING,OperationStatus.NEEDS_RECONCILIATION)
    with pytest.raises(ValueError):validate_operation_transition(OperationStatus.SUCCEEDED,OperationStatus.APPLYING)
    validate_step_transition(StepStatus.PLANNED,StepStatus.RUNNING)
    with pytest.raises(ValueError):validate_step_transition(StepStatus.UNKNOWN,StepStatus.RUNNING)
    with pytest.raises(ValueError):validate_step_transition(StepStatus.SUCCEEDED,StepStatus.SUCCEEDED)


def test_sensitive_snapshot_fields_and_query_strings_are_rejected_or_redacted(tmp_path):
    _,journal=setup_journal(tmp_path)
    actor=OperationActor(actor_id='operator:local',auth_method='test')
    with pytest.raises(ValueError,match='unapproved|sensitive or unreviewed'):
        journal.create_preview(actor,{'credentials':{'password':'never-store-me'}},'a'*64,'v1',datetime.now(timezone.utc)+timedelta(minutes=1))
    pid=journal.create_preview(actor,{'url':'https://service.example/path?token=secret#frag'},'a'*64,'v1',datetime.now(timezone.utc)+timedelta(minutes=1))
    with connect(str(tmp_path/'journal.sqlite')) as con:
        data=con.execute('SELECT safe_snapshot_json FROM lifecycle_previews WHERE id=?',(pid,)).fetchone()[0]
    assert 'secret' not in data and '?token=' not in data and '#frag' not in data


def test_operation_lease_is_exclusive_and_stale_release_is_fenced(tmp_path):
    _,journal=setup_journal(tmp_path);actor,_,op,_=seeded(journal)
    first=journal.claim_operation('worker-a',lease_seconds=60)
    assert first and first['id']==op
    assert journal.claim_operation('worker-b',lease_seconds=60) is None
    assert journal.release_operation(op,'worker-b',first['version']) is False
    assert journal.release_operation(op,'worker-a',first['version']) is True
    assert journal.claim_operation('worker-b',lease_seconds=60)['id']==op


def test_reconcile_unknown_never_makes_it_claimable_again(tmp_path):
    _,journal=setup_journal(tmp_path);_,_,op,_=seeded(journal)
    operation=journal.claim_operation('worker-a')
    step=journal.claim_next_step('worker-a')
    assert journal.finish_step(step['id'],'worker-a',step['fencing_token'],StepStatus.UNKNOWN,error_code='outcome_unknown')
    assert journal.claim_operation('worker-b') is None
    assert journal.claim_next_step('worker-b') is None
    assert journal.audit(op)[-1]['event_type']=='needs_reconciliation'


def test_cross_origin_mutations_are_rejected_but_same_origin_works(tmp_path,monkeypatch):
    from fastapi.testclient import TestClient
    from app import main
    monkeypatch.setattr(main,'DB_PATH',str(tmp_path/'csrf.sqlite'))
    client=TestClient(main.app,base_url='http://127.0.0.1:8000')
    body={'name':'Local','url':'http://local.test'}
    assert client.post('/api/services',json=body,headers={'Origin':'http://attacker.test'}).status_code==403
    assert client.post('/api/services',json=body,headers={'Origin':'http://127.0.0.1:8000'}).status_code==200


def test_operation_requires_current_lease_and_consistent_terminal_step_states(tmp_path):
    _,journal=setup_journal(tmp_path);actor,_,op,_=seeded(journal)
    with pytest.raises(ValueError,match='lease'):
        journal.mark_operation_terminal(op,OperationStatus.SUCCEEDED,actor,expected_version=1,worker_id='not-owner')
    lease=journal.claim_operation('worker-a')
    step=journal.claim_next_step('worker-a')
    with pytest.raises(ValueError,match='unresolved or failed'):
        journal.mark_operation_terminal(op,OperationStatus.SUCCEEDED,actor,expected_version=step['lease_operation_version'],worker_id='worker-a')
    assert journal.finish_step(step['id'],'worker-a',step['fencing_token'],StepStatus.SUCCEEDED)
    with connect(str(tmp_path/'journal.sqlite')) as con:version=con.execute('SELECT version FROM lifecycle_operations WHERE id=?',(op,)).fetchone()[0]
    new_version=journal.mark_operation_terminal(op,OperationStatus.SUCCEEDED,actor,expected_version=version,worker_id='worker-a')
    assert new_version==version+1


def test_manual_resume_is_audited_and_requires_reconciliation_first(tmp_path):
    _,journal=setup_journal(tmp_path)
    actor,_,op,_=seeded(journal,steps=[LifecycleOperationStep(id='step-ok',ordinal=0,resource_kind='internal_mock',action='ok'),LifecycleOperationStep(id='step-fail',ordinal=1,resource_kind='internal_mock',action='fail')])
    journal.claim_operation('worker-a')
    first=journal.claim_next_step('worker-a')
    journal.finish_step(first['id'],'worker-a',first['fencing_token'],StepStatus.SUCCEEDED)
    second=journal.claim_next_step('worker-a')
    journal.finish_step(second['id'],'worker-a',second['fencing_token'],StepStatus.FAILED,error_code='mock_failure')
    with connect(str(tmp_path/'journal.sqlite')) as con:version=con.execute('SELECT version FROM lifecycle_operations WHERE id=?',(op,)).fetchone()[0]
    journal.mark_operation_terminal(op,OperationStatus.PARTIAL,actor,expected_version=version,worker_id='worker-a')
    with connect(str(tmp_path/'journal.sqlite')) as con:version=con.execute('SELECT version FROM lifecycle_operations WHERE id=?',(op,)).fetchone()[0]
    new_version=journal.resume_partial_operation(op,actor,version)
    assert new_version==version+1
    assert journal.audit(op)[-1]['event_type']=='manual_continuation'


def test_step_lease_release_requires_proven_unstarted_action_and_refences(tmp_path):
    _,journal=setup_journal(tmp_path);_,_,_,_=seeded(journal)
    journal.claim_operation('worker-a')
    step=journal.claim_next_step('worker-a')
    with pytest.raises(ValueError,match='possibly started'):
        journal.release_unstarted_step(step['id'],'worker-a',step['fencing_token'],action_never_started=False,reason_code='not_started')
    assert journal.release_unstarted_step(step['id'],'worker-a',step['fencing_token'],action_never_started=True,reason_code='worker_shutdown')
    again=journal.claim_next_step('worker-a')
    assert again and again['fencing_token']>step['fencing_token']


def test_concurrent_apply_journal_requests_share_one_idempotent_operation(tmp_path):
    _,journal=setup_journal(tmp_path);actor=OperationActor(actor_id='operator:local',auth_method='test')
    pid=journal.create_preview(actor,{'service':{'name':'Race'}},'a'*64,'v1',datetime.now(timezone.utc)+timedelta(minutes=5))
    barrier=threading.Barrier(3)
    def apply(index):
        barrier.wait()
        return journal.create_operation(actor,pid,None,{'name':'Race'},'shared-idempotency-key',[LifecycleOperationStep(id=f'step-{index}',ordinal=0,resource_kind='internal_mock',action='record_test')])
    with ThreadPoolExecutor(2) as pool:
        futures=[pool.submit(apply,i) for i in range(2)]
        barrier.wait();results=[f.result() for f in futures]
    assert results[0][0]==results[1][0]
    assert sorted(result[1] for result in results)==[False,True]
    with connect(str(tmp_path/'journal.sqlite')) as con:
        assert con.execute('SELECT count(*) FROM lifecycle_operations').fetchone()[0]==1


def test_operation_and_steps_insert_rollback_together_on_step_failure(tmp_path):
    path,journal=setup_journal(tmp_path);actor,_,_,_=seeded(journal,key='original')
    pid=journal.create_preview(actor,{'service':{'name':'Atomic'}},'a'*64,'v1',datetime.now(timezone.utc)+timedelta(minutes=5))
    # Duplicate primary keys force failure after the operation and first step inserts.
    steps=[LifecycleOperationStep(id='dup',ordinal=0,resource_kind='internal_mock',action='a'),LifecycleOperationStep(id='dup',ordinal=1,resource_kind='internal_mock',action='b')]
    with pytest.raises(sqlite3.IntegrityError):journal.create_operation(actor,pid,None,{'name':'Atomic'},'atomic-key',steps)
    with connect(path) as con:
        assert con.execute('SELECT count(*) FROM lifecycle_operations').fetchone()[0]==1
        assert con.execute("SELECT count(*) FROM lifecycle_operation_steps WHERE id='dup'").fetchone()[0]==0
        assert con.execute("SELECT consumed_at FROM lifecycle_previews WHERE id=?",(pid,)).fetchone()[0] is None
        assert con.execute("SELECT count(*) FROM lifecycle_audit WHERE event_type='operation_created'").fetchone()[0]==1


def test_idempotency_mismatch_preview_content_actor_and_no_duplicate_audit(tmp_path):
    path,journal=setup_journal(tmp_path);actor,pid,op,_=seeded(journal,key='bound')
    with connect(path) as con:audit_before=con.execute("SELECT count(*) FROM lifecycle_audit WHERE event_type='operation_created'").fetchone()[0]
    # Exact replay is allowed even though the preview has now been consumed.
    same,created=journal.create_operation(actor,pid,None,{'name':'Internal mock'},'bound',[LifecycleOperationStep(id='new-generated-id',ordinal=0,resource_kind='internal_mock',action='record_test',ownership=OwnershipState.UNKNOWN)])
    assert (same,created)==(op,False)
    with connect(path) as con:assert con.execute("SELECT count(*) FROM lifecycle_audit WHERE event_type='operation_created'").fetchone()[0]==audit_before
    other_preview=journal.create_preview(actor,{'service':{'name':'Internal mock'}},'b'*64,'v1',datetime.now(timezone.utc)+timedelta(minutes=5))
    with pytest.raises(ValueError,match='different request'):
        journal.create_operation(actor,other_preview,None,{'name':'Internal mock'},'bound',[LifecycleOperationStep(id='new',ordinal=0,resource_kind='internal_mock',action='record_test',ownership=OwnershipState.UNKNOWN)])


def test_expired_operation_lease_rejects_step_update_before_step_lease_expiry(tmp_path,monkeypatch):
    _,journal=setup_journal(tmp_path);_,_,op,_=seeded(journal)
    fixed=datetime(2031,2,1,tzinfo=timezone.utc);monkeypatch.setattr('app.lifecycle.utcnow',lambda:fixed)
    journal.claim_operation('worker-a',lease_seconds=2)
    step=journal.claim_next_step('worker-a',lease_seconds=10)
    assert step['lease_operation_version']>=3
    monkeypatch.setattr('app.lifecycle.utcnow',lambda:fixed+timedelta(seconds=3))
    assert journal.finish_step(step['id'],'worker-a',step['fencing_token'],StepStatus.SUCCEEDED) is False
    assert journal.claim_operation('worker-b',lease_seconds=10) is None
    monkeypatch.setattr('app.lifecycle.utcnow',lambda:fixed+timedelta(seconds=11))
    assert journal.claim_operation('worker-b',lease_seconds=10) is None
    assert journal.audit(op)[-1]['event_type']=='needs_reconciliation'


def test_unknown_reconciliation_requires_verified_state_and_is_audited(tmp_path):
    path,journal=setup_journal(tmp_path);actor,_,op,_=seeded(journal)
    journal.claim_operation('worker-a');step=journal.claim_next_step('worker-a')
    journal.finish_step(step['id'],'worker-a',step['fencing_token'],StepStatus.UNKNOWN,error_code='result_unknown')
    with connect(path) as con:version=con.execute('SELECT version FROM lifecycle_operations WHERE id=?',(op,)).fetchone()[0]
    version=journal.reconcile_unknown_step(step['id'],actor,version,desired_state_confirmed=False,observed={'state':'absent'})
    with connect(path) as con:assert con.execute('SELECT status FROM lifecycle_operation_steps WHERE id=?',(step['id'],)).fetchone()[0]=='unknown'
    with pytest.raises(ValueError,match='unknown steps'):
        journal.resolve_reconciliation(op,actor,version)
    version=journal.reconcile_unknown_step(step['id'],actor,version,desired_state_confirmed=True,observed={'state':'present','answer':'192.0.2.5'})
    status,version=journal.resolve_reconciliation(op,actor,version)
    assert status==OperationStatus.SUCCEEDED
    events=[r['event_type'] for r in journal.audit(op)]
    assert events.count('unknown_step_still_unresolved')==1 and events.count('unknown_step_reconciled_success')==1
    assert events[-1]=='reconciliation_resolved'


def test_safe_filter_normalizes_nested_keys_arrays_and_rejects_url_userinfo(tmp_path):
    _,journal=setup_journal(tmp_path);actor=OperationActor(actor_id='local_operator',auth_method='trusted_loopback')
    for dangerous in [
        {'nested':[{'apiKey':'secret'}]},
        {'metadata':{'refreshToken':'secret'}},
        {'entries':[{'Authorization_Header':'secret'}]},
        {'data':{'environmentVariables':['A=B']}},
        {'request':{'rawResponseBody':'credential dump'}},
        {'url':'https://user:pass@example.test/path'},
        {'description':'ftp://example.test/file'},
        {'evidence':['javascript:alert(1)']},
        {'description':'Bearer abc.def'},
        {'evidence':{'state':'Basic Zm9vOmJhcg==' }},
        {'description':'apiKey=abc123'},
        {'description':'refreshToken: abc123'},
        {'result':{'state':'anything'}},
    ]:
        with pytest.raises(ValueError):journal.create_preview(actor,dangerous,'a'*64,'v1',datetime.now(timezone.utc)+timedelta(minutes=1))
    from app.lifecycle import _safe
    assert _safe({'description':'https://example.test/path?q=token-value#fragment'})=={'description':'https://example.test/path'}
    assert _safe({'evidence':['HTTP://example.test/a?x=1']})=={'evidence':['HTTP://example.test/a']}
    assert _safe({'description':'Ordinary service description'})=={'description':'Ordinary service description'}


def test_safe_uri_validation_is_strict_and_recursive():
    from app.lifecycle import _safe
    assert _safe({'url':'http://example.com/path?q=secret#fragment'})=={'url':'http://example.com/path'}
    assert _safe({'description':'https://example.com:8443/a%20b'})=={'description':'https://example.com:8443/a%20b'}
    assert _safe({'evidence':['HTTP://example.com/path?q=1#x']})=={'evidence':['HTTP://example.com/path']}
    assert _safe({'description':'Service endpoint: ready'})=={'description':'Service endpoint: ready'}
    assert _safe({'description':'The value is ordinary text, not a URL'})=={'description':'The value is ordinary text, not a URL'}
    # Application identifiers may contain colons and are not URL fields.
    assert _safe({'id':'docker_container:local:abc'})=={'id':'docker_container:local:abc'}

    invalid=[
        'http:example.com/path',
        'http: example.com/path',
        'https:/example.com',
        'https:///example.com',
        'https: //example.com',
        'https ://example.com',
        'javascript : alert(1)',
        'ftp://example.com/file',
        'ftp: example.com/file',
        'file:///etc/passwd',
        'javascript:alert(1)',
        'javascript: alert(1)',
        'data:text/plain,test',
        'mailto:user@example.com',
        'https://user@example.com/path',
        'https://user:password@example.com/path',
        ' https://example.com/path',
        'https://example.com /path',
        'https://example.com/line\nfeed',
        'https:\\example.com/path',
        'custom:opaque-value',
        ' https://example.com/path',
        'https://example.com/path ',
    ]
    for value in invalid:
        with pytest.raises(ValueError,match='URI|URL|scheme|control|whitespace'):
            _safe({'description':value})
    with pytest.raises(ValueError):
        _safe({'evidence':[{'description':'https:///nested.example/path'}]})


def test_safe_identifier_fields_reject_uri_shaped_values_but_keep_application_ids():
    from app.lifecycle import _safe
    invalid_by_field={
        'id':['javascript: alert(1)','https://example.com/path','custom:thing'],
        'actor_id':['javascript: alert(1)','https://example.com','http: example.com'],
        'worker_id':['javascript: alert(1)','ftp: example.com'],
        'operation_id':['javascript: alert(1)','https://example.com'],
        'step_id':['javascript: alert(1)','https://example.com'],
        'preview_id':['javascript: alert(1)','https://example.com'],
    }
    for field,values in invalid_by_field.items():
        for value in values:
            with pytest.raises(ValueError,match='identifier|URI|URL|scheme'):
                _safe({field:value})

    allowed={
        'id':'docker_container:local:abc',
        'actor_id':'operator:local',
        'worker_id':'worker:local',
        'operation_id':'operation-v2',
        'step_id':'step-v2',
        'preview_id':'preview-v2',
    }
    for field,value in allowed.items():
        assert _safe({field:value})=={field:value}


def test_operation_lease_expiring_before_step_claim_can_be_recovered(tmp_path,monkeypatch):
    _,journal=setup_journal(tmp_path);_,_,op,_=seeded(journal)
    fixed=datetime(2032,1,1,tzinfo=timezone.utc)
    monkeypatch.setattr('app.lifecycle.utcnow',lambda:fixed)
    first=journal.claim_operation('worker-a',lease_seconds=1)
    assert first
    monkeypatch.setattr('app.lifecycle.utcnow',lambda:fixed+timedelta(seconds=2))
    recovered=journal.claim_operation('worker-b',lease_seconds=30)
    assert recovered and recovered['id']==op
    with connect(str(tmp_path/'journal.sqlite')) as con:
        assert con.execute('SELECT status FROM lifecycle_operation_steps WHERE operation_id=?',(op,)).fetchone()[0]=='planned'
    step=journal.claim_next_step('worker-b')
    assert step and step['status']=='running'


def test_step_lease_expiring_before_operation_is_quarantined_and_stale_release_fails(tmp_path,monkeypatch):
    _,journal=setup_journal(tmp_path);_,_,op,_=seeded(journal)
    fixed=datetime(2033,1,1,tzinfo=timezone.utc)
    monkeypatch.setattr('app.lifecycle.utcnow',lambda:fixed)
    journal.claim_operation('worker-a',lease_seconds=20)
    step=journal.claim_next_step('worker-a',lease_seconds=1)
    monkeypatch.setattr('app.lifecycle.utcnow',lambda:fixed+timedelta(seconds=2))
    assert journal.finish_step(step['id'],'worker-a',step['fencing_token'],StepStatus.SUCCEEDED) is False
    assert journal.release_unstarted_step(step['id'],'worker-a',step['fencing_token'],action_never_started=True,reason_code='shutdown') is False
    assert journal.claim_operation('worker-b',lease_seconds=20) is None
    with connect(str(tmp_path/'journal.sqlite')) as con:
        assert tuple(con.execute('SELECT status FROM lifecycle_operations WHERE id=?',(op,)).fetchone())==('needs_reconciliation',)
        assert tuple(con.execute('SELECT status,attempt_count FROM lifecycle_operation_steps WHERE id=?',(step['id'],)).fetchone())==('unknown',1)


def test_backup_failure_aborts_migration_without_changing_legacy_database(tmp_path,monkeypatch):
    path=str(tmp_path/'legacy.sqlite');legacy_db(path)
    def fail(_path,_con):raise OSError('simulated backup failure')
    monkeypatch.setattr(database,'_backup_existing',fail)
    with pytest.raises(OSError,match='backup failure'):migrate(path)
    with sqlite3.connect(path) as con:
        assert con.execute('PRAGMA user_version').fetchone()[0]==0
        assert con.execute('SELECT name FROM services WHERE id=8').fetchone()[0]=='Keep'
        assert not con.execute("SELECT 1 FROM sqlite_master WHERE name='lifecycle_operations'").fetchone()


def test_interrupted_backup_temp_is_replaced_and_validated(tmp_path):
    path=str(tmp_path/'legacy.sqlite');legacy_db(path)
    temp=tmp_path/'legacy.sqlite.pre-migration-v3.bak.tmp';temp.write_bytes(b'partial sqlite backup')
    assert migrate(path)==3
    assert not temp.exists()
    with sqlite3.connect(tmp_path/'legacy.sqlite.pre-migration-v3.bak') as con:
        assert con.execute('PRAGMA quick_check').fetchone()[0]=='ok'
        assert con.execute('SELECT name FROM services WHERE id=8').fetchone()[0]=='Keep'


def test_corrupt_existing_backup_stops_upgrade_without_claiming_success(tmp_path):
    path=str(tmp_path/'legacy.sqlite');legacy_db(path)
    (tmp_path/'legacy.sqlite.pre-migration-v3.bak').write_bytes(b'not a database')
    with pytest.raises(RuntimeError,match='backup'):
        migrate(path)
    with sqlite3.connect(path) as con:
        assert con.execute('PRAGMA user_version').fetchone()[0]==0
        assert con.execute('SELECT answer FROM adguard_managed_rewrites WHERE id="dns-id"').fetchone()[0]=='192.0.2.8'


def test_schema_history_disagreement_stops_repeat_migration(tmp_path):
    path=str(tmp_path/'schema.sqlite');migrate(path)
    with sqlite3.connect(path) as con:con.execute('DELETE FROM schema_migrations WHERE version=2')
    with pytest.raises(RuntimeError,match='disagree'):
        migrate(path)
    with sqlite3.connect(path) as con:assert con.execute('PRAGMA user_version').fetchone()[0]==3


def test_malformed_legacy_graph_snapshot_is_preserved_and_endpoint_migrated(tmp_path,caplog):
    path=str(tmp_path/'damaged.sqlite');legacy_db(path)
    with sqlite3.connect(path) as con:con.execute("UPDATE graph_manual_relationships SET source_node_snapshot='not-json' WHERE id='edge-id'")
    assert migrate(path,'local')==3
    with sqlite3.connect(path) as con:
        row=con.execute("SELECT source_node,source_node_snapshot FROM graph_manual_relationships WHERE id='edge-id'").fetchone()
    assert row==('docker_container:local:old','not-json')
    assert 'preserving malformed legacy graph snapshot' in caplog.text


def test_upgrade_from_v2_reconciles_old_running_step_and_preserves_audit_and_ownership(tmp_path):
    path=str(tmp_path/'v2.sqlite');con=sqlite3.connect(path)
    con.row_factory=sqlite3.Row
    con.execute('BEGIN IMMEDIATE')
    database._v1(con,'local');con.execute('INSERT INTO schema_migrations(version) VALUES(1)')
    database._v2(con);con.execute('INSERT INTO schema_migrations(version) VALUES(2)');con.execute('PRAGMA user_version=2')
    con.execute("INSERT INTO services(id,name,url) VALUES(9,'Legacy service','http://legacy.test')")
    con.execute("INSERT INTO adguard_managed_rewrites VALUES('owner-9','legacy.home.arpa','192.0.2.9')")
    now=datetime.now(timezone.utc).isoformat()
    con.execute("INSERT INTO lifecycle_previews VALUES('preview-v2','local_operator','{}','a','v1',?,?,?)",(now,(datetime.now(timezone.utc)+timedelta(minutes=5)).isoformat(),now))
    con.execute("INSERT INTO lifecycle_operations(id,service_id,service_snapshot_json,actor_id,status,preview_id,preview_digest,idempotency_key,created_at,updated_at,lease_owner,lease_expires_at) VALUES('operation-v2',9,'{}','local_operator','applying','preview-v2','a','old-key',?,?,'old-worker',?)",(now,now,(datetime.now(timezone.utc)+timedelta(minutes=1)).isoformat()))
    con.execute("INSERT INTO lifecycle_operation_steps(id,operation_id,ordinal,resource_kind,action,status,ownership_at_plan,precondition_json,intended_json,created_at,started_at,lease_owner,lease_expires_at,fencing_token) VALUES('step-v2','operation-v2',0,'internal_mock','test','running','unknown','{}','{}',?,?,'old-worker',?,4)",(now,now,(datetime.now(timezone.utc)+timedelta(minutes=1)).isoformat()))
    con.execute("INSERT INTO lifecycle_audit(operation_id,actor_id,event_type,safe_details_json,created_at) VALUES('operation-v2','local_operator','operation_created','{}',?)",(now,))
    con.commit();con.close()
    assert migrate(path)==3
    with connect(path) as upgraded:
        assert upgraded.execute('SELECT name FROM services WHERE id=9').fetchone()[0]=='Legacy service'
        assert upgraded.execute("SELECT id FROM adguard_managed_rewrites WHERE id='owner-9'").fetchone()[0]=='owner-9'
        assert tuple(upgraded.execute("SELECT status,error_code FROM lifecycle_operation_steps WHERE id='step-v2'").fetchone())==('unknown','upgrade_inflight_unknown')
        assert tuple(upgraded.execute("SELECT status,needs_reconciliation FROM lifecycle_operations WHERE id='operation-v2'").fetchone())==('needs_reconciliation',1)
        assert upgraded.execute("SELECT count(*) FROM lifecycle_audit WHERE operation_id='operation-v2'").fetchone()[0]==2
        assert upgraded.execute("SELECT request_fingerprint FROM lifecycle_operations WHERE id='operation-v2'").fetchone()[0]==''
        assert len(upgraded.execute("SELECT idempotency_key FROM lifecycle_operations WHERE id='operation-v2'").fetchone()[0])==64
    with sqlite3.connect(tmp_path/'v2.sqlite.pre-migration-v3.bak') as backup:
        assert backup.execute('PRAGMA user_version').fetchone()[0]==2
        assert backup.execute("SELECT name FROM services WHERE id=9").fetchone()[0]=='Legacy service'


def test_idempotency_key_and_request_material_are_hashed_in_sqlite(tmp_path):
    path,journal=setup_journal(tmp_path);actor,_,op,_=seeded(journal,key='visible-test-key')
    with connect(path) as con:
        row=con.execute('SELECT idempotency_key,request_fingerprint FROM lifecycle_operations WHERE id=?',(op,)).fetchone()
    assert row['idempotency_key']!='visible-test-key' and len(row['idempotency_key'])==64
    assert len(row['request_fingerprint'])==64


def test_preview_expiry_is_checked_and_exact_consumed_replay_is_the_only_exception(tmp_path):
    _,journal=setup_journal(tmp_path);actor=OperationActor(actor_id='operator:local',auth_method='test')
    expired=journal.create_preview(actor,{'service':{'name':'expired'}},'c'*64,'v1',datetime.now(timezone.utc)-timedelta(seconds=1))
    with pytest.raises(ValueError,match='expired'):
        journal.create_operation(actor,expired,None,{'name':'expired'},'expired-key',[])
    pid=journal.create_preview(actor,{'service':{'name':'once'}},'d'*64,'v1',datetime.now(timezone.utc)+timedelta(minutes=1))
    journal.create_operation(actor,pid,None,{'name':'once'},'once-key',[])
    replay,created=journal.create_operation(actor,pid,None,{'name':'once'},'once-key',[])
    assert not created
    with pytest.raises(ValueError,match='consumed'):
        journal.create_operation(actor,pid,None,{'name':'different'},'different-key',[])


def test_audit_and_operation_history_survive_service_catalog_deletion(tmp_path):
    path,journal=setup_journal(tmp_path);actor=OperationActor(actor_id='operator:local',auth_method='test')
    with connect(path) as con:con.execute("INSERT INTO services(id,name,url) VALUES(88,'Tracked','http://tracked.test')")
    pid=journal.create_preview(actor,{'service':{'name':'Tracked'}},'e'*64,'v1',datetime.now(timezone.utc)+timedelta(minutes=1))
    op,_=journal.create_operation(actor,pid,88,{'name':'Tracked'},'tracking-key',[])
    with connect(path) as con:con.execute('DELETE FROM services WHERE id=88')
    with connect(path) as con:
        stored=con.execute('SELECT service_id FROM lifecycle_operations WHERE id=?',(op,)).fetchone()[0]
        entries=con.execute('SELECT actor_id,event_type,operation_id,created_at FROM lifecycle_audit WHERE operation_id=?',(op,)).fetchall()
    assert stored==88 and len(entries)==1
    assert tuple(entries[0])==('operator:local','operation_created',op,entries[0]['created_at'])


def test_state_models_reject_unknown_enums_and_fake_trusted_actors():
    with pytest.raises(ValueError):LifecycleOperationStep(id='bad',ordinal=0,resource_kind='X!',action='run')
    with pytest.raises(ValueError):OperationActor(actor_id='remote-user',auth_method='trusted_loopback')
    from app.lifecycle import trusted_local_actor
    actor=trusted_local_actor()
    assert (actor.actor_id,actor.auth_method)==('local_operator','trusted_loopback')


def test_audit_is_append_only_and_foreign_key_protected(tmp_path):
    path,journal=setup_journal(tmp_path);actor,_,op,_=seeded(journal,key='append-only')
    with connect(path) as con:
        audit_id=con.execute('SELECT id FROM lifecycle_audit WHERE operation_id=?',(op,)).fetchone()[0]
        with pytest.raises(sqlite3.IntegrityError,match='append-only'):
            con.execute('UPDATE lifecycle_audit SET event_type="changed" WHERE id=?',(audit_id,))
        with pytest.raises(sqlite3.IntegrityError,match='append-only'):
            con.execute('DELETE FROM lifecycle_audit WHERE id=?',(audit_id,))
        with pytest.raises(sqlite3.IntegrityError):
            con.execute('DELETE FROM lifecycle_operations WHERE id=?',(op,))
        assert con.execute('SELECT event_type FROM lifecycle_audit WHERE id=?',(audit_id,)).fetchone()[0]=='operation_created'


def test_retry_after_failed_upgrade_succeeds_when_source_and_backup_match(tmp_path,monkeypatch):
    path=str(tmp_path/'retry.sqlite');legacy_db(path);original=database._v2;calls={'n':0}
    def fail_once(con):
        calls['n']+=1
        if calls['n']==1:
            con.execute('CREATE TABLE rolled_back_once (id INTEGER)')
            raise RuntimeError('injected failure')
        return original(con)
    monkeypatch.setattr(database,'_v2',fail_once)
    with pytest.raises(RuntimeError,match='injected failure'):migrate(path)
    assert migrate(path)==3
    assert calls['n']==2
    with sqlite3.connect(path) as con:
        assert con.execute('PRAGMA user_version').fetchone()[0]==3
        assert con.execute("SELECT name FROM services WHERE id=8").fetchone()[0]=='Keep'
        assert not con.execute("SELECT 1 FROM sqlite_master WHERE name='rolled_back_once'").fetchone()
    assert (tmp_path/'retry.sqlite.pre-migration-v3.bak').exists()


def test_valid_same_version_backup_with_changed_source_is_rejected_and_preserved(tmp_path):
    path=str(tmp_path/'changed.sqlite');legacy_db(path)
    with sqlite3.connect(path) as con:database._backup_existing(path,con)
    backup=tmp_path/'changed.sqlite.pre-migration-v3.bak'
    before=backup.read_bytes()
    with sqlite3.connect(path) as con:con.execute("UPDATE services SET name='Changed after backup' WHERE id=8")
    with pytest.raises(RuntimeError,match='does not match current database contents'):
        migrate(path)
    assert backup.read_bytes()==before
    with sqlite3.connect(path) as con:
        assert con.execute('PRAGMA user_version').fetchone()[0]==0
        assert con.execute('SELECT name FROM services WHERE id=8').fetchone()[0]=='Changed after backup'
