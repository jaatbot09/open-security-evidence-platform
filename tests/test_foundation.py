import pytest
from sqlalchemy import inspect, select
from osep.config import Settings
from osep.db import run_migrations
from osep.evidence_store import EvidenceStore
from osep.models import Assessment, AuditEvent, Finding
from osep.services import (ServiceError, active_scope, amend_scope, create_assessment,
                           decide_approval, verify_finding)
from osep.services import add_finding_claim

def make(session, **kw):
    return create_assessment(session, "Test", "I own this local test app and authorise assessment.",
                             ["http://127.0.0.1:8000/"], allow_private=True, **kw)

def test_config_defaults_and_env(monkeypatch, tmp_path):
    s = Settings()
    assert s.host == "127.0.0.1" and s.ai_provider == "disabled"
    monkeypatch.setenv("OSEP_PRODUCT_NAME", "Renamed Platform")
    monkeypatch.setenv("OSEP_DATA_DIR", str(tmp_path))
    s2 = Settings.from_env()
    assert s2.product_name == "Renamed Platform" and s2.data_dir == tmp_path
    monkeypatch.setenv("OSEP_AI_PROVIDER", "bogus")
    with pytest.raises(ValueError): Settings.from_env()

def test_migrations_from_empty_db(tmp_path):
    settings = Settings(data_dir=tmp_path / "mig")
    run_migrations(settings)
    from osep.db import make_engine
    tables = set(inspect(make_engine(settings.database_url)).get_table_names())
    assert {"assessments", "scopes", "findings", "evidence", "audit_events",
            "approvals", "operations", "coverage_items", "alembic_version"} <= tables

def test_authorisation_required(session):
    with pytest.raises(ServiceError):
        create_assessment(session, "X", "", ["http://127.0.0.1:8000/"])
    with pytest.raises(ServiceError):
        create_assessment(session, "X", "ok", [])
    with pytest.raises(ServiceError):
        create_assessment(session, "X", "ok", ["ftp://example.com/"])
    with pytest.raises(ServiceError):
        create_assessment(session, "X", "ok", ["http://user:pass@127.0.0.1/"])

def test_scope_amendment_before_and_after_execution(session):
    a = make(session)
    result = amend_scope(session, a.id, ["http://127.0.0.1:9000/"])
    assert result == {"status": "applied", "scope_version": 2}
    assert active_scope(session, a.id).targets == ["http://127.0.0.1:9000/"]
    from datetime import datetime, timezone
    a.execution_started_at = datetime.now(timezone.utc); session.commit()
    result = amend_scope(session, a.id, ["http://127.0.0.1:9999/"])
    assert result["status"] == "pending_approval"
    # Immutable until approved:
    assert active_scope(session, a.id).targets == ["http://127.0.0.1:9000/"]
    decide_approval(session, result["approval_id"], approve=False)
    assert active_scope(session, a.id).targets == ["http://127.0.0.1:9000/"]
    result2 = amend_scope(session, a.id, ["http://127.0.0.1:9999/"])
    decide_approval(session, result2["approval_id"], approve=True)
    assert active_scope(session, a.id).targets == ["http://127.0.0.1:9999/"]
    assert active_scope(session, a.id).version == 3

def test_finding_cannot_be_created_confirmed(session):
    a = make(session)
    with pytest.raises(ServiceError):
        add_finding_claim(session, a.id, "Claim", initial_state="Confirmed")

def test_severity_confidence_separate_and_verify_lifecycle(session):
    a = make(session)
    f, created, *_ = add_finding_claim(session, a.id, "Claim", severity="high", confidence="low")
    session.commit()
    assert created and f.state == "Unverified" and f.severity == "high" and f.confidence == "low"
    with pytest.raises(ServiceError):  # human confirmation needs evidence
        verify_finding(session, f.id, "confirmed", "trust me")
    verify_finding(session, f.id, "inconclusive", "not enough data")
    assert session.get(Finding, f.id).state == "Unverified"
    verify_finding(session, f.id, "confirmed", "reproduced locally", evidence_text="curl output redacted")
    assert session.get(Finding, f.id).state == "Confirmed"

def test_evidence_store_content_addressed_and_traversal_safe(tmp_path):
    store = EvidenceStore(tmp_path / "ev")
    digest = store.put(b"hello evidence")
    assert store.verify(digest) and store.get(digest) == b"hello evidence"
    with pytest.raises(ValueError): store.get("../../etc/passwd")
    assert store.exists("../../etc/passwd") is False

def test_audit_events_recorded(session):
    a = make(session)
    actions = [e.action for e in session.scalars(select(AuditEvent)).all()]
    assert "assessment.created" in actions
