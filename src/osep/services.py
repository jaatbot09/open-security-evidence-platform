from __future__ import annotations
import hashlib, json
from datetime import datetime, timezone
from sqlalchemy import select
from .audit import audit
from .models import (Approval, Asset, Assessment, CoverageItem, Evidence, Finding,
                     FindingState, Hypothesis, Observation, Provenance, Scope,
                     Verification, norm_confidence, norm_severity)
from .scope import canonical_url, ScopeError
from .security import redact

class ServiceError(ValueError): pass

def active_scope(session, assessment_id) -> Scope | None:
    return session.scalar(select(Scope).where(Scope.assessment_id == assessment_id, Scope.active.is_(True))
                          .order_by(Scope.version.desc()))

def create_assessment(session, name, authorisation, targets, description="",
                      allow_private=False, excluded_paths=None, max_requests=200,
                      max_concurrency=2, timeout_seconds=10.0, rate_limit_per_second=5.0,
                      max_response_bytes=1024 * 1024, actor="operator"):
    if not (name or "").strip(): raise ServiceError("Assessment name is required")
    if not (authorisation or "").strip():
        raise ServiceError("Explicit authorisation declaration is required")
    if not targets: raise ServiceError("At least one authorised scope target is required")
    canon_targets = []
    for t in targets:
        try: canon_targets.append(canonical_url(t))
        except ScopeError as e: raise ServiceError(f"Invalid scope target {t!r}: {e}")
    if max_requests < 1 or max_requests > 10000: raise ServiceError("max_requests must be 1..10000")
    if max_concurrency < 1 or max_concurrency > 10: raise ServiceError("max_concurrency must be 1..10")
    if timeout_seconds <= 0 or timeout_seconds > 120: raise ServiceError("timeout_seconds must be (0,120]")
    if rate_limit_per_second <= 0 or rate_limit_per_second > 1000:
        raise ServiceError("rate_limit_per_second must be (0,1000]")
    if max_response_bytes < 1024 or max_response_bytes > 64 * 1024 * 1024:
        raise ServiceError("max_response_bytes must be 1KiB..64MiB")
    if len(canon_targets) > 50: raise ServiceError("At most 50 scope targets")
    a = Assessment(name=name.strip()[:300], description=description or "",
                   authorisation=authorisation.strip(), status="draft")
    session.add(a); session.flush()
    scope = Scope(assessment_id=a.id, version=1, targets_json=json.dumps(canon_targets),
                  excluded_paths_json=json.dumps(excluded_paths or []),
                  allow_private=bool(allow_private), max_requests=max_requests,
                  max_concurrency=max_concurrency, timeout_seconds=timeout_seconds,
                  rate_limit_per_second=rate_limit_per_second,
                  max_response_bytes=max_response_bytes, active=True)
    session.add(scope); session.flush()
    for t in canon_targets: get_or_create_asset(session, a.id, t)
    audit(session, "assessment.created", f"name={a.name} targets={canon_targets} allow_private={allow_private}",
          actor=actor, assessment_id=a.id)
    session.commit()
    return a

def amend_scope(session, assessment_id, new_targets, actor="operator", reason="",
                allow_private=None, excluded_paths=None):
    """Scope is immutable after execution starts: amendments then require a
    pending Approval; approving it activates the new scope version."""
    a = session.get(Assessment, assessment_id)
    if a is None: raise ServiceError("Assessment not found")
    canon = []
    for t in new_targets:
        try: canon.append(canonical_url(t))
        except ScopeError as e: raise ServiceError(f"Invalid scope target {t!r}: {e}")
    if not canon: raise ServiceError("Scope amendment needs at least one target")
    current = active_scope(session, assessment_id)
    payload = {"targets": canon,
               "allow_private": current.allow_private if allow_private is None else bool(allow_private),
               "excluded_paths": current.excluded_paths if excluded_paths is None else excluded_paths,
               "reason": reason, "base_version": current.version if current else 0}
    if a.execution_started_at is not None:
        ap = Approval(assessment_id=a.id, kind="scope_amendment", subject=json.dumps(payload),
                      status="pending", requested_by=actor, reason=reason)
        session.add(ap); session.flush()
        audit(session, "scope.amendment_requested", f"approval={ap.id} targets={canon}",
              actor=actor, assessment_id=a.id)
        session.commit()
        return {"status": "pending_approval", "approval_id": ap.id}
    scope = _activate_scope(session, a, current, payload)
    audit(session, "scope.amended", f"version={scope.version} targets={canon}", actor=actor, assessment_id=a.id)
    session.commit()
    return {"status": "applied", "scope_version": scope.version}

def _activate_scope(session, assessment, current, payload):
    if current: current.active = False
    scope = Scope(assessment_id=assessment.id, version=(current.version + 1 if current else 1),
                  targets_json=json.dumps(payload["targets"]),
                  excluded_paths_json=json.dumps(payload.get("excluded_paths") or []),
                  allow_private=bool(payload.get("allow_private")),
                  max_requests=current.max_requests if current else 200,
                  max_concurrency=current.max_concurrency if current else 2,
                  timeout_seconds=current.timeout_seconds if current else 10.0,
                  rate_limit_per_second=current.rate_limit_per_second if current else 5.0,
                  max_response_bytes=current.max_response_bytes if current else 1024 * 1024,
                  active=True)
    session.add(scope); session.flush()
    for t in payload["targets"]: get_or_create_asset(session, assessment.id, t)
    return scope

def decide_approval(session, approval_id, approve: bool, actor="operator", reason=""):
    ap = session.get(Approval, approval_id)
    if ap is None: raise ServiceError("Approval not found")
    if ap.status != "pending": raise ServiceError(f"Approval already {ap.status}")
    ap.status = "approved" if approve else "denied"
    ap.decided_by = actor; ap.reason = reason or ap.reason
    ap.decided_at = datetime.now(timezone.utc)
    session.flush()
    if approve and ap.kind == "scope_amendment":
        a = session.get(Assessment, ap.assessment_id)
        payload = json.loads(ap.subject)
        current = active_scope(session, a.id)
        if payload.get("base_version") is not None and current is not None \
                and payload["base_version"] != current.version:
            ap.status = "denied"; ap.reason = "Stale amendment: scope version moved since request"
            session.flush()
            audit(session, "approval.stale_rejected", f"approval={ap.id}", actor=actor,
                  assessment_id=ap.assessment_id)
            session.commit()
            raise ServiceError("Stale scope amendment rejected: scope version has moved")
        _activate_scope(session, a, current, payload)
    audit(session, "approval.decided", f"approval={ap.id} kind={ap.kind} status={ap.status}",
          actor=actor, assessment_id=ap.assessment_id)
    session.commit()
    return ap

def get_or_create_asset(session, assessment_id, url, kind="web"):
    try: canon = redact(canonical_url(url))
    except ScopeError: canon = redact(str(url))[:2000]
    asset = session.scalar(select(Asset).where(Asset.assessment_id == assessment_id, Asset.url == canon))
    if asset is None:
        asset = Asset(assessment_id=assessment_id, url=canon, kind=kind)
        session.add(asset); session.flush()
    return asset

def dedupe_key(assessment_id, title, asset_url, rule_id):
    raw = f"{assessment_id}|{title.strip().lower()}|{(asset_url or '').strip().lower()}|{(rule_id or '').strip().lower()}"
    return hashlib.sha256(raw.encode()).hexdigest()

def add_finding_claim(session, assessment_id, title, description="", severity="unknown",
                      confidence="unknown", asset_url="", rule_id="", cwe="",
                      remediation="", provenance=None, evidence_text="", evidence_title="",
                      actor="operator", initial_state=FindingState.UNVERIFIED.value,
                      adopt_existing=True):
    """Add a claim. Imported/AI claims must use Unverified (default); only the
    verification service may move a finding to Confirmed/Rejected."""
    if initial_state not in (FindingState.UNVERIFIED.value, FindingState.SUSPECTED.value):
        raise ServiceError("Findings can only be created Unverified or Suspected; "
                           "Confirmed/Rejected require verification evidence")
    asset = get_or_create_asset(session, assessment_id, asset_url) if asset_url else None
    key = dedupe_key(assessment_id, title, asset_url, rule_id)
    if not adopt_existing:
        # Engine findings use a distinct dedupe namespace so an imported
        # claim can never be adopted/confirmed with attacker text/severity,
        # while engine re-runs still dedupe against engine findings.
        key = dedupe_key(assessment_id, title + "|engine", asset_url, rule_id)
    existing = session.scalar(select(Finding).where(Finding.assessment_id == assessment_id,
                                                    Finding.dedupe_key == key))
    conflict = False
    if existing is not None:
        finding = existing
        if norm_severity(severity) != finding.severity and norm_severity(severity) != "unknown":
            conflict = True
        created = False
    else:
        finding = Finding(assessment_id=assessment_id, asset_id=asset.id if asset else None,
                          title=redact(title)[:500], description=redact(description),
                          remediation=redact(remediation), severity=norm_severity(severity),
                          confidence=norm_confidence(confidence), state=initial_state,
                          rule_id=(rule_id or "")[:300], cwe=(cwe or "")[:40], dedupe_key=key)
        session.add(finding); session.flush(); created = True
    obs = Observation(assessment_id=assessment_id, asset_id=asset.id if asset else None,
                      finding_id=finding.id, provenance_id=provenance.id if provenance else None,
                      summary=redact(title)[:1000],
                      detail=redact(description)[:4000] + (" [CONFLICT: severity differs from existing finding]" if conflict else ""),
                      conflict=conflict)
    session.add(obs); session.flush()
    ev = None
    if evidence_text or evidence_title:
        ev = Evidence(assessment_id=assessment_id, finding_id=finding.id,
                      provenance_id=provenance.id if provenance else None, kind="text",
                      title=redact(evidence_title)[:500], content=redact(evidence_text)[:20000],
                      artefact_sha256=provenance.artefact_sha256 if provenance else "")
        session.add(ev); session.flush()
    return finding, created, conflict, obs, ev

def verify_finding(session, finding_id, outcome, reason, actor="operator",
                   method="human_review", evidence_text="", hypothesis_id=None):
    if outcome not in ("confirmed", "rejected", "inconclusive"):
        raise ServiceError("Outcome must be confirmed, rejected, or inconclusive")
    finding = session.get(Finding, finding_id)
    if finding is None: raise ServiceError("Finding not found")
    if outcome == "confirmed" and not (evidence_text or "").strip():
        raise ServiceError("Confirmation requires recorded evidence text")
    prov = Provenance(assessment_id=finding.assessment_id, source_type="verification",
                      tool=method, actor=actor, detail=redact(reason)[:2000])
    session.add(prov); session.flush()
    ev = None
    if evidence_text:
        ev = Evidence(assessment_id=finding.assessment_id, finding_id=finding.id,
                      provenance_id=prov.id, kind="text", title=f"Verification evidence ({method})",
                      content=redact(evidence_text)[:20000])
        session.add(ev); session.flush()
    if outcome == "confirmed" and method == "human_review":
        ap = Approval(assessment_id=finding.assessment_id, kind="human_confirmation",
                      subject=json.dumps({"finding_id": finding.id}), status="approved",
                      requested_by=actor, decided_by=actor, reason=reason,
                      decided_at=datetime.now(timezone.utc))
        session.add(ap); session.flush()
    ver = Verification(assessment_id=finding.assessment_id, finding_id=finding.id,
                       hypothesis_id=hypothesis_id, evidence_id=ev.id if ev else None,
                       outcome=outcome, method=method, reason=redact(reason), actor=actor)
    session.add(ver); session.flush()
    if outcome == "confirmed": finding.state = FindingState.CONFIRMED.value
    elif outcome == "rejected": finding.state = FindingState.REJECTED.value
    # inconclusive: state unchanged — absence of proof is not proof either way
    if hypothesis_id:
        h = session.get(Hypothesis, hypothesis_id)
        if h: h.status = {"confirmed": "supported", "rejected": "rejected"}.get(outcome, "inconclusive")
    audit(session, "finding.verified", f"finding={finding.id} outcome={outcome} method={method}",
          actor=actor, assessment_id=finding.assessment_id)
    session.commit()
    return ver

def add_coverage(session, assessment_id, area, status, detail=""):
    if status not in ("tested", "skipped", "blocked", "untested"):
        raise ServiceError("Invalid coverage status")
    item = CoverageItem(assessment_id=assessment_id, area=area[:500], status=status, detail=redact(detail)[:2000])
    session.add(item); session.flush()
    return item

def manual_evidence(session, assessment_id, title, content, asset_url="", severity="unknown",
                    confidence="unknown", actor="operator"):
    if session.get(Assessment, assessment_id) is None:
        raise ServiceError("Assessment not found")
    prov = Provenance(assessment_id=assessment_id, source_type="manual", tool="manual_entry", actor=actor)
    session.add(prov); session.flush()
    finding, created, conflict, obs, ev = add_finding_claim(
        session, assessment_id, title, description=content, severity=severity,
        confidence=confidence, asset_url=asset_url, provenance=prov,
        evidence_text=content, evidence_title="Manual evidence", actor=actor)
    audit(session, "evidence.manual", f"finding={finding.id} created={created}", actor=actor,
          assessment_id=assessment_id)
    session.commit()
    return finding
