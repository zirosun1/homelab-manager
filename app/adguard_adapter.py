"""AdGuard Home DNS rewrite adapter using the official /control rewrite API."""
from __future__ import annotations

import hashlib
import ipaddress
import re
from urllib.parse import urlsplit

import httpx


class AdGuardError(RuntimeError): pass
class AdGuardAuthenticationError(AdGuardError): pass
class AdGuardUnavailable(AdGuardError): pass
class AdGuardInvalidResponse(AdGuardError): pass
class AdGuardConflict(AdGuardError): pass
class AdGuardNotFound(AdGuardError): pass
class AdGuardRateLimited(AdGuardError): pass


def normalize_record(domain: str, answer: str, enabled=None) -> dict:
    domain = domain.strip().lower()
    if domain.endswith('.'):domain=domain[:-1]
    if domain.startswith('*.'):
        domain = '*.' + domain[2:]
        host = domain[2:]
    else:
        host = domain
    if len(domain) > 253 or not host or any(not p for p in host.split('.')):
        raise ValueError('Invalid DNS domain')
    try:
        ascii_host = host.encode('idna').decode('ascii')
        if len(ascii_host)+(2 if domain.startswith('*.') else 0)>253 or any(len(label) > 63 or not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]*[a-z0-9])?', label) for label in ascii_host.split('.')):
            raise ValueError
    except (UnicodeError, ValueError):
        raise ValueError('Invalid DNS domain') from None
    domain = ('*.' if domain.startswith('*.') else '') + ascii_host
    try: ipaddress.ip_address(host)
    except ValueError: pass
    else: raise ValueError('DNS rewrite domain must be a hostname')
    answer = answer.strip()
    if answer.endswith('.'):answer=answer[:-1]
    try:
        parsed = ipaddress.ip_address(answer)
        if getattr(parsed,'scope_id',None):raise ValueError('Scoped IPv6 addresses are not valid rewrite answers')
        answer = parsed.compressed
        record_type = 'A' if parsed.version == 4 else 'AAAA'
    except ValueError:
        if ':' in answer:
            raise ValueError('Invalid IPv6 answer')
        if re.fullmatch(r'\d+(?:\.\d+){3}', answer):
            raise ValueError('Invalid IPv4 answer')
        candidate = answer.lower()
        if candidate.startswith('*.'):
            raise ValueError('CNAME answer cannot be a wildcard')
        if not candidate or any(not p for p in candidate.split('.')):
            raise ValueError('Answer must be an IPv4, IPv6, or CNAME hostname')
        try:
            ascii_answer = candidate.encode('idna').decode('ascii')
        except UnicodeError:
            raise ValueError('Invalid CNAME target') from None
        if len(ascii_answer)>253 or any(len(label) > 63 or not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]*[a-z0-9])?', label) for label in ascii_answer.split('.')):
            raise ValueError('Invalid CNAME target')
        answer = ascii_answer
        record_type = 'CNAME'
    return {'domain': domain, 'answer': answer, 'record_type': record_type, 'enabled': enabled if isinstance(enabled, bool) else None}


def rewrite_id(domain, answer):
    normalized = normalize_record(domain, answer)
    raw = f"{normalized['domain']}\0{normalized['answer']}".encode()
    return 'dns_rewrite:' + hashlib.sha256(raw).hexdigest()[:24]


class AdGuardAdapter:
    def __init__(self, mode='mock', base_url='', username='', password='', timeout=5.0, transport=None):
        mode = mode.strip().lower()
        if mode not in {'mock', 'real'}: raise ValueError('ADGUARD_MODE must be mock or real')
        self.mode, self.base_url = mode, base_url.rstrip('/')
        self.username, self.password, self.timeout, self.transport = username, password, timeout, transport
        self._mock_records = [dict(x) for x in MOCK_REWRITES]
        if mode == 'real':
            parsed = urlsplit(self.base_url)
            if parsed.scheme not in {'http', 'https'} or not parsed.netloc or parsed.username or parsed.password or not username or not password:
                raise ValueError('AdGuard real mode requires ADGUARD_BASE_URL, ADGUARD_USERNAME, and ADGUARD_PASSWORD')

    def _request(self, method, path, payload=None):
        try:
            with httpx.Client(timeout=self.timeout, transport=self.transport, auth=(self.username, self.password), follow_redirects=False) as client:
                response = client.request(method, self.base_url + '/control' + path, json=payload)
            if response.status_code in (401, 403): raise AdGuardAuthenticationError('AdGuard authentication failed')
            if response.status_code == 409: raise AdGuardConflict('AdGuard rewrite conflicts with an existing record')
            if response.status_code == 404: raise AdGuardNotFound('AdGuard rewrite was not found')
            if response.status_code == 429: raise AdGuardRateLimited('AdGuard is rate limiting requests')
            if 400 <= response.status_code < 500: raise AdGuardInvalidResponse('AdGuard rejected the rewrite request; verify API version and record format')
            response.raise_for_status()
            if response.content:
                try: return response.json()
                except ValueError: raise AdGuardInvalidResponse('AdGuard returned invalid JSON') from None
            return None
        except AdGuardError: raise
        except httpx.TimeoutException: raise AdGuardUnavailable('AdGuard request timed out') from None
        except httpx.HTTPError: raise AdGuardUnavailable('AdGuard is unavailable') from None

    def list_rewrites(self):
        raw = self._mock_records if self.mode == 'mock' else self._request('GET', '/rewrite/list')
        if not isinstance(raw, list): raise AdGuardInvalidResponse('AdGuard rewrite list must be an array')
        result=[]
        try:
            for item in raw:
                if not isinstance(item, dict) or not isinstance(item.get('domain'), str) or not isinstance(item.get('answer'), str): raise ValueError
                normalized=normalize_record(item['domain'], item['answer'], item.get('enabled'))
                result.append({**normalized, 'id':rewrite_id(normalized['domain'],normalized['answer']), 'source':'adguard_home'})
        except (ValueError, TypeError): raise AdGuardInvalidResponse('AdGuard rewrite response is malformed') from None
        if len({x['id'] for x in result}) != len(result): raise AdGuardInvalidResponse('AdGuard returned duplicate rewrite records')
        return result

    def add(self, domain, answer, enabled=None):
        item=normalize_record(domain,answer,enabled)
        if self.mode == 'mock':
            if any(x['domain'].casefold()==item['domain'].casefold() for x in self._mock_records): raise AdGuardConflict('A rewrite already exists for this domain')
            self._mock_records.append(dict(item)); return
        payload={k:item[k] for k in ('domain','answer')}
        if enabled is not None: payload['enabled']=enabled
        self._request('POST','/rewrite/add',payload)

    def update(self, old_domain, old_answer, domain, answer, enabled=None):
        target=normalize_record(old_domain,old_answer)
        updated=normalize_record(domain,answer,enabled)
        if self.mode == 'mock':
            index=next((i for i,x in enumerate(self._mock_records) if x['domain']==target['domain'] and x['answer']==target['answer']),None)
            if index is None: raise AdGuardNotFound('AdGuard rewrite was not found')
            if any(i!=index and x['domain']==updated['domain'] for i,x in enumerate(self._mock_records)): raise AdGuardConflict('A rewrite already exists for this domain')
            self._mock_records[index]=updated; return
        target_payload={k:target[k] for k in ('domain','answer')}
        update_payload={k:updated[k] for k in ('domain','answer')}
        if enabled is not None: update_payload['enabled']=enabled
        self._request('PUT','/rewrite/update',{'target':target_payload,'update':update_payload})

    def delete(self, domain, answer):
        item=normalize_record(domain,answer)
        if self.mode == 'mock':
            index=next((i for i,x in enumerate(self._mock_records) if x['domain']==item['domain'] and x['answer']==item['answer']),None)
            if index is None: raise AdGuardNotFound('AdGuard rewrite was not found')
            self._mock_records.pop(index); return
        self._request('POST','/rewrite/delete',{k:item[k] for k in ('domain','answer')})


MOCK_REWRITES=[
    {'domain':'nas.home.arpa','answer':'192.168.10.230','enabled':True},
    {'domain':'*.apps.home.arpa','answer':'192.168.10.230','enabled':True},
    {'domain':'alias.home.arpa','answer':'nas.home.arpa','enabled':True},
]
