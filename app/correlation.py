"""Conservative NPM backend to Docker/service correlation."""
from urllib.parse import urlparse

def correlate_backend(host, containers, services, manual=None):
    backend=(host.get('forward_host') or '').strip().lower().rstrip('.')
    port=host.get('forward_port')
    manual=manual or {}
    if manual.get('container_id') or manual.get('service_id'):
        container=next((x for x in containers if x.get('id')==manual.get('container_id')),None)
        service=next((x for x in services if x.get('id')==manual.get('service_id')),None)
        public={k:v for k,v in container.items() if k!='detail'} if container else None
        return {'container':public,'service':service,'confidence':1.0,'confidence_label':'manual','evidence':['saved_manual_link']}
    candidates=[]
    for container in containers:
        detail=container.get('detail') or {}
        networks=detail.get('networks') or {}
        ips={str(v.get('ip_address') or '').lower() for v in networks.values() if v.get('ip_address')}
        aliases={str(a).lower().rstrip('.') for v in networks.values() for a in v.get('aliases',[]) if a}
        name=(container.get('name') or '').lower().rstrip('.')
        port_matches=set()
        for exposed,mappings in (detail.get('ports') or {}).items():
            try: port_matches.add(int(exposed.split('/')[0]))
            except (ValueError,AttributeError): pass
            for mapping in mappings or []:
                try: port_matches.add(int(mapping.get('HostPort')))
                except (ValueError,TypeError): pass
        evidence=[]; score=0.0
        if backend in ips:
            evidence.append('container_ip'); score=max(score,.68)
        if backend==name or backend in aliases:
            evidence.append('container_name_or_network_alias'); score=max(score,.55)
        if port in port_matches:
            evidence.append('port_match'); score=min(1.0,score+.18) if score else .45
        matched_service=None
        for service in services:
            service_host=''; service_port=None
            try:
                parsed=urlparse(service.get('url') or '')
                service_host=(parsed.hostname or '').lower().rstrip('.')
                service_port=parsed.port
            except ValueError: pass
            configured=(service.get('container') or '').strip().lower().lstrip('/')
            service_container_match=configured in {name,backend,container.get('id','').lower()}
            endpoint_match=service_host==backend and service_port==port
            if service_container_match or endpoint_match:
                matched_service=service
                evidence.append('service_catalog_container' if service_container_match else 'service_catalog_endpoint')
                score=max(score,.94 if service_container_match and (backend in ips or backend in aliases or backend==name) else .83)
                break
        if evidence:
            public={k:v for k,v in container.items() if k!='detail'}
            candidates.append({'container':public,'service':matched_service,'confidence':min(score,1.0),'confidence_label':'high' if score>=.85 else 'medium' if score>=.7 else 'low','evidence':list(dict.fromkeys(evidence))})
    if not candidates:
        for service in services:
            try:
                parsed=urlparse(service.get('url') or '')
                if (parsed.hostname or '').lower().rstrip('.')==backend and parsed.port==port:
                    return {'container':None,'service':service,'confidence':.83,'confidence_label':'high','evidence':['service_catalog_endpoint']}
            except ValueError: pass
        return {'container':None,'service':None,'confidence':0.0,'confidence_label':'none','evidence':[]}
    return max(candidates,key=lambda x:x['confidence'])
