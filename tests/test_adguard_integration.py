"""Opt-in mutation test for a disposable AdGuard Home instance only."""
import os
import uuid
import pytest
from app.adguard_adapter import AdGuardAdapter

pytestmark = pytest.mark.skipif(os.getenv('ADGUARD_INTEGRATION') != '1', reason='requires explicit ADGUARD_INTEGRATION=1')


def test_real_rewrite_add_update_delete():
    base=os.getenv('ADGUARD_BASE_URL','');username=os.getenv('ADGUARD_USERNAME','');password=os.getenv('ADGUARD_PASSWORD','')
    if not base or not username or not password:pytest.skip('AdGuard integration credentials are not configured')
    adapter=AdGuardAdapter('real',base,username,password)
    domain=f"hm-test-{uuid.uuid4().hex[:12]}.invalid"
    changed=f"hm-updated-{uuid.uuid4().hex[:12]}.invalid"
    adapter.add(domain,'192.0.2.10')
    try:
        assert any(x['domain']==domain for x in adapter.list_rewrites())
        adapter.update(domain,'192.0.2.10',changed,'target.invalid')
        assert any(x['domain']==changed and x['answer']=='target.invalid' for x in adapter.list_rewrites())
    finally:
        rows=adapter.list_rewrites()
        for item in rows:
            if item['domain'] in {domain,changed}:
                adapter.delete(item['domain'],item['answer'])
