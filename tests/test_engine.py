import pytest
from sqlalchemy import select
from osep import assess as engine
from osep.models import Approval, CoverageItem, Finding, Hypothesis, Operation
from osep.services import ServiceError, create_assessment, decide_approval

def make(session, target):
    a = create_assessment(session, "Engine", "I authorise testing my local app.",
                          [target], allow_private=True, max_requests=100)
    from osep.services import active_scope
    scope = active_scope(session, a.id); scope.rate_limit_per_second = 1000; session.commit()
    return a

def confirmed_titles(session):
    return {f.title for f in session.scalars(select(Finding).where(Finding.state == "Confirmed")).all()}

def test_engine_vulnerable_app_ground_truth(session, settings, vuln_server):
    a = make(session, vuln_server)
    summary = engine.run_assessment(session, settings, a.id)
    titles = confirmed_titles(session)
    assert any("Content-Security-Policy" in t for t in titles)
    assert any("CORS wildcard" in t for t in titles)
    assert any("Cookie session missing flags" in t for t in titles)
    assert any("banner discloses version" in t for t in titles)
    assert any("Directory listing" in t for t in titles)
    assert any("plain HTTP" in t for t in titles)
    assert summary["coverage"]["tested"] >= 8
    assert summary["coverage"]["untested"] >= 2  # .git queued + authenticated + business logic
    # Approval-required check was queued, not executed:
    op = session.scalar(select(Operation).where(Operation.check_id == "exposed_path"))
    assert op.status == "pending_approval"
    with pytest.raises(ServiceError):
        engine.execute_approved_operation(session, settings, op.id)
    # Approve then execute: exposed .git confirmed from evidence.
    decide_approval(session, op.approval_id, approve=True)
    result = engine.execute_approved_operation(session, settings, op.id)
    assert result["exposed"] is True and result["finding_state"] == "Confirmed"
    # Hypotheses lifecycle recorded:
    hyps = session.scalars(select(Hypothesis)).all()
    assert hyps and all(h.status in ("supported", "rejected") for h in hyps)

def test_engine_clean_app_no_false_confirmed_headers(session, settings, clean_server):
    a = make(session, clean_server)
    engine.run_assessment(session, settings, a.id)
    titles = confirmed_titles(session)
    assert not any("Content-Security-Policy" in t for t in titles)
    assert not any("CORS wildcard" in t for t in titles)
    assert not any("Cookie" in t for t in titles)
    assert not any("Directory listing" in t for t in titles)
    rejected = session.scalars(select(Finding).where(Finding.state == "Rejected")).all()
    assert rejected  # controls present -> hypotheses rejected with evidence

def test_plan_queues_approval_and_denied_cannot_execute(session, settings, vuln_server):
    a = make(session, vuln_server)
    ops = engine.create_plan(session, a.id)
    assert any(o.decision == "approval_required" for o in ops)
    denied = Operation(assessment_id=a.id, check_id="exploit", url=vuln_server,
                       decision="denied", status="blocked")
    session.add(denied); session.commit()
    with pytest.raises(ServiceError):
        engine.execute_approved_operation(session, settings, denied.id)

def test_retest_after_fix(session, settings, vuln_server, clean_server):
    a = make(session, vuln_server)
    engine.run_assessment(session, settings, a.id)
    f = session.scalar(select(Finding).where(Finding.rule_id == "header:content-security-policy",
                                             Finding.state == "Confirmed"))
    assert f is not None
    # Still vulnerable: retest confirms again.
    assert engine.retest_finding(session, settings, f.id)["outcome"] == "confirmed"
    # Point asset at clean server is out of scope -> inconclusive, not fake success.
    from osep.models import Asset
    asset = session.get(Asset, f.asset_id); asset.url = clean_server; session.commit()
    assert engine.retest_finding(session, settings, f.id)["outcome"] == "inconclusive"

def test_coverage_never_claims_secure(session, settings, clean_server):
    a = make(session, clean_server)
    engine.run_assessment(session, settings, a.id)
    statuses = {c.status for c in session.scalars(select(CoverageItem)).all()}
    assert "untested" in statuses

def test_execute_marks_execution_started_and_single_use(session, settings, vuln_server):
    a = make(session, vuln_server)
    ops = engine.create_plan(session, a.id)
    ops2 = engine.create_plan(session, a.id)
    assert len(ops2) == len(ops)  # idempotent plan
    op = [o for o in ops if o.check_id == "exposed_path"][0]
    decide_approval(session, op.approval_id, approve=True)
    engine.execute_approved_operation(session, settings, op.id)
    from osep.models import Assessment
    assert session.get(Assessment, a.id).execution_started_at is not None
    with pytest.raises(ServiceError):  # single-use
        engine.execute_approved_operation(session, settings, op.id)
    # Scope now immutable without approval:
    from osep.services import amend_scope
    assert amend_scope(session, a.id, ["http://127.0.0.1:9999/"])["status"] == "pending_approval"

def test_imported_claim_not_adopted_by_engine(session, settings, vuln_server):
    import json as _json
    from osep.ingest import import_report
    a = make(session, vuln_server)
    payload = [{"title": "Missing Content-Security-Policy header", "severity": "critical",
                "description": "attacker text", "asset_url": vuln_server,
                "rule_id": "header:content-security-policy"}]
    import_report(session, settings, a.id, "r.json", _json.dumps(payload).encode())
    engine.run_assessment(session, settings, a.id)
    imported = session.scalar(select(Finding).where(Finding.severity == "critical"))
    assert imported.state == "Unverified" and imported.description == "attacker text"
    engine_finding = session.scalar(select(Finding).where(
        Finding.rule_id == "header:content-security-policy", Finding.state == "Confirmed"))
    assert engine_finding is not None and engine_finding.severity == "medium"
