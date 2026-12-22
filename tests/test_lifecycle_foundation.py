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
    assert migrate(path,'local')==2
    assert migrate(path,'local')==2
    con=connect(path)
    try:
        assert con.execute('PRAGMA foreign_keys').fetchone()[0]==1
        assert con.execute('PRAGMA user_version').fetchone()[0]==2
        assert [r[0] for r in con.execute('SELECT version FROM schema_migrations ORDER BY version')]==[1,2]
        assert con.execute('SELECT name FROM services WHERE id=8').fetchone()[0]=='Keep'
        assert con.execute('SELECT domain FROM adguard_managed_rewrites WHERE id="dns-id"').fetchone()[0]=='keep.home.arpa'
        assert con.execute('SELECT evidence_source FROM graph_manual_relationships WHERE id="edge-id"').fetchone()[0]=='operator_assertion'
        assert con.execute('SELECT source_node FROM graph_manual_relationships WHERE id="edge-id"').fetchone()[0]=='docker_container:local:old'
        assert con.execute('SELECT service_id FROM npm_service_links WHERE host_id="51"').fetchone()[0]==8
        assert con.execute('SELECT count(*) FROM lifecycle_operations').fetchone()[0]==0
    finally:con.close()
    assert (tmp_path/'legacy.sqlite.pre-migration.bak').exists()



def test_concurrent_first_start_migrations_are_serialized(tmp_path):
    path=str(tmp_path/'concurrent.sqlite');legacy_db(path)
    with ThreadPoolExecutor(6) as pool:versions=list(pool.map(lambda _:migrate(path,'local'),range(6)))
    assert versions==[2]*6
    assert (tmp_path/'concurrent.sqlite.pre-migration.bak').exists()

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
    assert (tmp_path/'legacy.sqlite.pre-migration.bak').exists()


def setup_journal(tmp_path):
    path=str(tmp_path/'journal.sqlite');migrate(path)
    return path,LifecycleJournal(lambda:connect(path))


def seeded(journal, actor=None, steps=None, key='request-1'):
    actor=actor or OperationActor(actor_id='operator:local',auth_method='configured_local_credential')
    pid=journal.create_preview(actor,{'service':{'name':'Internal mock'}},'digest-1','v1',datetime.now(timezone.utc)+timedelta(minutes=5))
    step_list=steps or [LifecycleOperationStep(id='step-1',ordinal=0,resource_kind='internal_mock',action='record_test',ownership=OwnershipState.UNKNOWN)]
    op,created=journal.create_operation(actor,pid,None,{'name':'Internal mock'},key,step_list)
    return actor,pid,op,created


def test_idempotency_key_returns_single_operation(tmp_path):
    _,journal=setup_journal(tmp_path); actor,pid,op,_=seeded(journal)
    second,created=journal.create_operation(actor,pid,None,{'name':'Internal mock'},'request-1',[LifecycleOperationStep(id='other-step',ordinal=0,resource_kind='internal_mock',action='record_test')])
    assert (second,created)==(op,False)
    with pytest.raises(ValueError,match='another request'):
        journal.create_operation(OperationActor(actor_id='operator:other',auth_method='configured_local_credential'),pid,None,{},'request-1',[])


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
    assert journal.finish_step(row['id'],row['lease_owner'],row['fencing_token'],StepStatus.SUCCEEDED,{'result':'mock-only'}) is True
    assert journal.audit(op)


def test_expired_lease_becomes_unknown_and_is_not_reclaimed(tmp_path,monkeypatch):
    _,journal=setup_journal(tmp_path);_,_,op,_=seeded(journal)
    fixed=datetime(2030,1,1,tzinfo=timezone.utc)
    monkeypatch.setattr('app.lifecycle.utcnow',lambda:fixed)
    operation=journal.claim_operation('worker-a',lease_seconds=1)
    step=journal.claim_next_step('worker-a',lease_seconds=1)
    monkeypatch.setattr('app.lifecycle.utcnow',lambda:fixed+timedelta(seconds=2))
    restarted=LifecycleJournal(lambda:connect(str(tmp_path/'journal.sqlite')))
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
    actor=OperationActor(actor_id='operator:local',auth_method='configured_local_credential')
    with pytest.raises(ValueError,match='sensitive data'):
        journal.create_preview(actor,{'credentials':{'password':'never-store-me'}},'x','v1',datetime.now(timezone.utc)+timedelta(minutes=1))
    pid=journal.create_preview(actor,{'url':'https://service.example/path?token=secret#frag'},'x','v1',datetime.now(timezone.utc)+timedelta(minutes=1))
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


def test_operation_requires_consistent_terminal_step_states(tmp_path):
    _,journal=setup_journal(tmp_path);actor,_,op,_=seeded(journal)
    with pytest.raises(ValueError,match='incomplete'):
        journal.mark_operation_terminal(op,OperationStatus.SUCCEEDED,actor)


def test_manual_resume_is_audited_and_requires_reconciliation_first(tmp_path):
    _,journal=setup_journal(tmp_path);actor,_,op,_=seeded(journal)
    lease=journal.claim_operation('worker-a')
    step=journal.claim_next_step('worker-a')
    assert journal.finish_step(step['id'],'worker-a',step['fencing_token'],StepStatus.FAILED,error_code='mock_failure')
    journal.mark_operation_terminal(op,OperationStatus.PARTIAL,actor)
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
    _,journal=setup_journal(tmp_path);actor=OperationActor(actor_id='operator:local',auth_method='configured_local_credential')
    pid=journal.create_preview(actor,{'service':{'name':'Race'}},'same-digest','v1',datetime.now(timezone.utc)+timedelta(minutes=5))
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
