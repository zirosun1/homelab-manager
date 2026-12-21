"""Read-only Nginx Proxy Manager API adapter."""
from __future__ import annotations
from datetime import datetime, timezone
from threading import RLock
from urllib.parse import quote
import httpx

class NPMError(RuntimeError): pass
class NPMAuthenticationError(NPMError): pass
class NPMNotFound(NPMError): pass
class NPMUnavailable(NPMError): pass
class NPMInvalidResponse(NPMError): pass

class NPMAdapter:
    def __init__(self, mode='mock', base_url='', email='', password='', timeout=5.0, transport=None):
        mode=mode.lower().strip()
        if mode not in {'mock','real'}: raise ValueError('NPM_MODE must be mock or real')
        self.mode=mode; self.base_url=base_url.rstrip('/').removesuffix('/api'); self.email=email; self.password=password
        self.timeout=timeout; self.transport=transport; self._token=None; self._expires=None; self._lock=RLock()
        if mode=='real' and (not self.base_url.startswith(('http://','https://')) or not email or not password):
            raise ValueError('NPM real mode requires NPM_BASE_URL, NPM_EMAIL, and NPM_PASSWORD')

    @staticmethod
    def _parse_expiry(value):
        try:
            parsed=datetime.fromisoformat(value.replace('Z','+00:00'))
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except (AttributeError,ValueError):
            raise NPMInvalidResponse('NPM token response has invalid expiration')

    def _auth(self):
        try:
            with httpx.Client(timeout=self.timeout,transport=self.transport) as c:
                r=c.post(self.base_url+'/api/tokens',json={'identity':self.email,'secret':self.password})
            if r.status_code in (401,403): raise NPMAuthenticationError('NPM credentials were rejected')
            r.raise_for_status(); data=r.json()
        except NPMError: raise
        except httpx.TimeoutException as exc: raise NPMUnavailable('NPM request timed out') from exc
        except httpx.HTTPError as exc: raise NPMUnavailable('NPM is unavailable') from exc
        except ValueError as exc: raise NPMInvalidResponse('NPM returned invalid JSON') from exc
        if isinstance(data,dict) and data.get('requires_2fa'):
            raise NPMAuthenticationError('NPM account requires 2FA, which is not configured')
        if not isinstance(data,dict) or not isinstance(data.get('token'),str) or not data['token']:
            raise NPMInvalidResponse('NPM token response is malformed')
        self._token=data['token']; self._expires=self._parse_expiry(data.get('expires'))

    def _ensure_token(self,force=False):
        with self._lock:
            if force or not self._token or not self._expires or datetime.now(timezone.utc)>=self._expires:
                self._auth()
            return self._token

    def _get(self,path,params=None):
        for attempt in range(2):
            token=self._ensure_token(force=attempt>0)
            try:
                with httpx.Client(timeout=self.timeout,transport=self.transport) as c:
                    r=c.get(self.base_url+'/api'+path,params=params,headers={'Authorization':'Bearer '+token,'Accept':'application/json'})
                if r.status_code==401 and attempt==0:
                    self._token=None
                    continue
                if r.status_code in (401,403): raise NPMAuthenticationError('NPM rejected the access token')
                if r.status_code==404: raise NPMNotFound('NPM resource was not found')
                r.raise_for_status()
                return r.json()
            except NPMError: raise
            except httpx.TimeoutException as exc: raise NPMUnavailable('NPM request timed out') from exc
            except httpx.HTTPError as exc: raise NPMUnavailable('NPM is unavailable') from exc
            except ValueError as exc: raise NPMInvalidResponse('NPM returned invalid JSON') from exc
        raise NPMAuthenticationError('NPM authorization failed')

    @staticmethod
    def _list(data,kind):
        if not isinstance(data,list) or any(not isinstance(x,dict) for x in data):
            raise NPMInvalidResponse(f'NPM {kind} response must be an array of objects')
        return data

    def proxy_hosts(self):
        if self.mode=='mock': return MOCK_PROXY_HOSTS
        return self._list(self._get('/nginx/proxy-hosts',{'expand':'certificate'}),'proxy hosts')

    def proxy_host(self,host_id):
        if self.mode=='mock':
            found=next((x for x in MOCK_PROXY_HOSTS if x['id']==host_id),None)
            if not found: raise NPMNotFound('NPM proxy host was not found')
            return found
        data=self._get('/nginx/proxy-hosts/'+quote(str(host_id),safe=''))
        if not isinstance(data,dict): raise NPMInvalidResponse('NPM proxy host response must be an object')
        return data

    def redirection_hosts(self):
        if self.mode=='mock': return MOCK_REDIRECTION_HOSTS
        return self._list(self._get('/nginx/redirection-hosts',{'expand':'certificate'}),'redirection hosts')

    def dead_hosts(self):
        if self.mode=='mock': return MOCK_DEAD_HOSTS
        return self._list(self._get('/nginx/dead-hosts'),'dead hosts')

    def certificates(self):
        if self.mode=='mock': return MOCK_CERTIFICATES
        rows=self._list(self._get('/nginx/certificates'),'certificates')
        # Never pass certificate `meta` wholesale: some NPM builds include private-key material there.
        allowed_meta={'dns_challenge','letsencrypt_agree','letsencrypt_email'}
        return [{k:x.get(k) for k in ('id','created_on','modified_on','provider','nice_name','domain_names','expires_on') if k in x} | {'meta':{k:v for k,v in (x.get('meta') or {}).items() if k in allowed_meta}} for x in rows]

MOCK_CERTIFICATES=[{'id':41,'provider':'letsencrypt','nice_name':'dashboard.example.test','domain_names':['dashboard.example.test'],'expires_on':'2099-01-01T00:00:00Z','meta':{'dns_challenge':False}}]
MOCK_PROXY_HOSTS=[{'id':101,'domain_names':['homepage.example.test'],'forward_host':'homepage','forward_port':3000,'forward_scheme':'http','enabled':True,'certificate_id':41,'ssl_forced':True,'certificate':MOCK_CERTIFICATES[0],'meta':{'nginx_online':True,'nginx_err':None}}]
MOCK_REDIRECTION_HOSTS=[{'id':201,'domain_names':['old.example.test'],'forward_domain_name':'dashboard.example.test','forward_scheme':'https','forward_http_code':301,'enabled':True,'certificate_id':0}]
MOCK_DEAD_HOSTS=[{'id':301,'domain_names':['dead.example.test'],'enabled':False,'certificate_id':0}]
