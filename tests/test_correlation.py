from app.correlation import correlate_backend

def fixture():
    containers=[{'id':'abc','name':'web-one','detail':{'networks':{'net':{'ip_address':'172.20.0.4','aliases':['web','web-one']}},'ports':{'8080/tcp':[{'HostPort':'18080'}]}}}]
    services=[{'id':4,'name':'Web','url':'http://web:8080','container':'web-one'}]
    return containers,services

def test_name_only_is_low_confidence_and_not_proof():
    containers,services=fixture()
    result=correlate_backend({'forward_host':'web-one','forward_port':9999},containers,[])
    assert result['container']['id']=='abc' and result['confidence_label']=='low'
    assert result['confidence']<.7

def test_alias_and_port_corroboration_raises_confidence():
    containers,services=fixture()
    result=correlate_backend({'forward_host':'web','forward_port':8080},containers,[])
    assert result['confidence_label']=='medium'
    assert {'container_name_or_network_alias','port_match'}<=set(result['evidence'])

def test_ip_and_published_port_with_service_metadata_is_high_confidence():
    containers,services=fixture()
    result=correlate_backend({'forward_host':'172.20.0.4','forward_port':18080},containers,services)
    assert result['confidence_label']=='high' and result['service']['id']==4
    assert {'container_ip','port_match'}<=set(result['evidence'])

def test_ip_without_matching_port_is_not_high_confidence():
    containers,services=fixture()
    result=correlate_backend({'forward_host':'172.20.0.4','forward_port':8888},containers,[])
    assert result['confidence_label']=='low'

def test_service_endpoint_correlates_without_container_guess():
    result=correlate_backend({'forward_host':'web','forward_port':8080},[],[{'id':4,'name':'Web','url':'http://web:8080'}])
    assert result['container'] is None and result['service']['id']==4
    assert result['evidence']==['service_catalog_endpoint']

def test_manual_link_overrides_automatic_confidence():
    containers,services=fixture()
    result=correlate_backend({'forward_host':'elsewhere','forward_port':80},containers,services,{'container_id':'abc','service_id':4})
    assert result['confidence_label']=='manual' and result['confidence']==1.0
