import pytest
from osep.broker import BrokerDenied, ExecutionBroker
from osep.policy import OperationRequest, PolicyController
from osep.services import active_scope, create_assessment

def make(session, target="http://127.0.0.1:8000/", allow_private=True, **kw):
    a = create_assessment(session, "Policy", "Authorised.", [target], allow_private=allow_private, **kw)
    return a, active_scope(session, a.id)

def test_out_of_scope_and_denied_checks(session):
    a, scope = make(session)
    p = PolicyController()
    assert p.evaluate(a, scope, OperationRequest("discovery", "http://127.0.0.1:8000/page")).decision == "allowed"
    assert p.evaluate(a, scope, OperationRequest("discovery", "http://127.0.0.1:9000/")).decision == "denied"
    assert p.evaluate(a, scope, OperationRequest("discovery", "https://127.0.0.1:8000/")).decision == "denied"
    assert p.evaluate(a, scope, OperationRequest("exploit", "http://127.0.0.1:8000/")).decision == "denied"
    assert p.evaluate(a, scope, OperationRequest("shell", "http://127.0.0.1:8000/")).decision == "denied"
    assert p.evaluate(a, scope, OperationRequest("discovery", "http://127.0.0.1:8000/", method="POST")).decision == "denied"
    assert p.evaluate(a, scope, OperationRequest("exposed_path", "http://127.0.0.1:8000/.git/HEAD")).decision == "approval_required"
    assert p.evaluate(a, scope, OperationRequest("exposed_path", "http://127.0.0.1:8000/.git/HEAD"),
                      approved=True).decision == "allowed"

def test_private_and_dns_policy(session):
    a, scope = make(session, target="http://example.test/", allow_private=False)
    p = PolicyController(resolver=lambda host: ["93.184.216.34"])
    assert p.evaluate(a, scope, OperationRequest("discovery", "http://example.test/")).decision == "allowed"
    # DNS rebinding to private address must be denied:
    p2 = PolicyController(resolver=lambda host: ["127.0.0.1"])
    assert p2.evaluate(a, scope, OperationRequest("discovery", "http://example.test/")).decision == "denied"
    # Unresolvable fails closed:
    def boom(host): raise OSError("no dns")
    p3 = PolicyController(resolver=boom)
    assert p3.evaluate(a, scope, OperationRequest("discovery", "http://example.test/")).decision == "denied"
    a2, scope2 = make(session, target="http://127.0.0.1:8000/", allow_private=False)
    assert p.evaluate(a2, scope2, OperationRequest("discovery", "http://127.0.0.1:8000/")).decision == "denied"

def test_excluded_paths_and_budget(session):
    a, scope = make(session, excluded_paths=["/admin"], max_requests=2)
    p = PolicyController()
    assert p.evaluate(a, scope, OperationRequest("discovery", "http://127.0.0.1:8000/admin/panel")).decision == "denied"
    assert p.evaluate(a, scope, OperationRequest("discovery", "http://127.0.0.1:8000/"),
                      requests_used=2).decision == "denied"

def test_no_authorisation_denied(session):
    a, scope = make(session)
    a.authorisation = ""
    p = PolicyController()
    assert p.evaluate(a, scope, OperationRequest("discovery", "http://127.0.0.1:8000/")).decision == "denied"

def test_broker_redirect_escape_blocked(session, vuln_server):
    a, scope = make(session, target=vuln_server)
    with ExecutionBroker(session, a, scope) as broker:
        resp = broker.fetch("discovery", vuln_server)
        assert resp.status_code == 200
        with pytest.raises(BrokerDenied):
            broker.fetch("discovery", vuln_server + "redirect-out")

def test_broker_budget_enforced(session, vuln_server):
    a, scope = make(session, target=vuln_server, max_requests=1)
    scope.rate_limit_per_second = 1000; session.commit()
    with ExecutionBroker(session, a, scope) as broker:
        assert broker.fetch("discovery", vuln_server).status_code == 200
        with pytest.raises(BrokerDenied):
            broker.fetch("discovery", vuln_server)

def test_ai_request_gets_no_extra_rights(session):
    a, scope = make(session)
    p = PolicyController()
    op = OperationRequest("exploit", "http://127.0.0.1:8000/", requested_by="ai")
    assert p.evaluate(a, scope, op).decision == "denied"
    # Policy has no AI-mutation surface:
    assert not hasattr(p, "set_scope") and not hasattr(p, "grant")

def test_encoded_path_escape_denied(session):
    a, scope = make(session, target="http://127.0.0.1:8000/app/", excluded_paths=["/admin"])
    p = PolicyController()
    for url in ("http://127.0.0.1:8000/app/%2e%2e/admin",
                "http://127.0.0.1:8000/app/..;/admin",
                "http://127.0.0.1:8000/app/%2fadmin"):
        assert p.evaluate(a, scope, OperationRequest("discovery", url)).decision == "denied", url

def test_cgnat_treated_as_private(session):
    a, scope = make(session, target="http://example.test/", allow_private=False)
    p = PolicyController(resolver=lambda host: ["100.64.1.1"])
    assert p.evaluate(a, scope, OperationRequest("discovery", "http://example.test/")).decision == "denied"
