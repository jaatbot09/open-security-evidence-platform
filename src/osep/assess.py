from __future__ import annotations
import json, re
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse
from sqlalchemy import select
from . import ai as ai_gateway
from .audit import audit
from .broker import BrokerDenied, ExecutionBroker
from .models import (Approval, Asset, Finding, Hypothesis, Observation, Operation,
                     Provenance, Verification)
from .policy import CHECK_CATALOGUE, OperationRequest, PolicyController
from .security import redact
from .services import ServiceError, active_scope, add_coverage, add_finding_claim, get_or_create_asset, verify_finding

SECURITY_HEADERS = [
    ("content-security-policy", "Content-Security-Policy", "medium",
     "Add a Content-Security-Policy header restricting script/object sources."),
    ("x-content-type-options", "X-Content-Type-Options", "low",
     "Set X-Content-Type-Options: nosniff."),
    ("referrer-policy", "Referrer-Policy", "low",
     "Set a Referrer-Policy such as strict-origin-when-cross-origin."),
]

def create_plan(session, assessment_id):
    """Deterministic plan: catalogue checks against each scope target.
    Approval-class checks become pending operations, not executions."""
    from .models import Assessment
    a = session.get(Assessment, assessment_id)
    if a is None: raise ServiceError("Assessment not found")
    scope = active_scope(session, assessment_id)
    if scope is None: raise ServiceError("Assessment has no scope")
    policy = PolicyController()
    planned = []
    for target in scope.targets:
        for check_id in ("discovery", "robots", "sitemap", "openapi_discovery",
                         "security_headers", "cookie_flags", "cors_check",
                         "server_banner", "directory_listing", "tls_posture", "exposed_path"):
            url = urljoin(target if target.endswith("/") else target + "/",
                          ".git/HEAD" if check_id == "exposed_path" else "")
            existing = session.scalar(select(Operation).where(
                Operation.assessment_id == a.id, Operation.check_id == check_id,
                Operation.url == url,
                Operation.status.in_(("planned", "pending_approval"))))
            if existing is not None:
                planned.append(existing); continue
            decision = policy.evaluate(a, scope, OperationRequest(check_id, url))
            op = Operation(assessment_id=a.id, check_id=check_id, url=url,
                           decision=decision.decision,
                           status="pending_approval" if decision.decision == "approval_required"
                                  else "planned" if decision.decision == "allowed" else "blocked",
                           detail="; ".join(decision.reasons))
            session.add(op); session.flush()
            if decision.decision == "approval_required":
                ap = Approval(assessment_id=a.id, kind="operation",
                              subject=json.dumps({"operation_id": op.id, "check_id": check_id, "url": url}),
                              status="pending", requested_by="engine",
                              reason=CHECK_CATALOGUE[check_id][1])
                session.add(ap); session.flush(); op.approval_id = ap.id
            planned.append(op)
    audit(session, "assessment.planned", f"operations={len(planned)}", actor="engine", assessment_id=a.id)
    session.commit()
    return planned

def _record_check(session, assessment, asset, prov, check_id, title, present, severity,
                  remediation, evidence_text, confidence="high"):
    """Hypothesis -> evidence -> verification. Present control rejects the
    hypothesis; absent control confirms a finding from platform evidence."""
    hyp = Hypothesis(assessment_id=assessment.id, asset_id=asset.id if asset else None,
                     statement=f"{title} on {asset.url if asset else 'target'}",
                     origin="deterministic", status="open")
    session.add(hyp); session.flush()
    finding, created, conflict, obs, ev = add_finding_claim(
        session, assessment.id, title, description=evidence_text, severity=severity,
        confidence=confidence, asset_url=asset.url if asset else "", rule_id=check_id,
        remediation=remediation, provenance=prov, evidence_text=evidence_text,
        evidence_title=f"Engine evidence: {check_id}", actor="engine",
        initial_state="Suspected", adopt_existing=False)
    hyp.finding_id = finding.id; session.flush()
    if present:
        verify_finding(session, finding.id, "rejected",
                       f"Control present in fetched response; hypothesis rejected. {evidence_text}",
                       actor="engine", method=f"engine:{check_id}", evidence_text=evidence_text,
                       hypothesis_id=hyp.id)
    else:
        verify_finding(session, finding.id, "confirmed",
                       f"Control absent in fetched response under authorised scope. {evidence_text}",
                       actor="engine", method=f"engine:{check_id}", evidence_text=evidence_text,
                       hypothesis_id=hyp.id)
    return finding

def run_assessment(session, settings, assessment_id, transport=None, resolver=None,
                   use_ai=False, actor="engine"):
    from .models import Assessment
    a = session.get(Assessment, assessment_id)
    if a is None: raise ServiceError("Assessment not found")
    if not (a.authorisation or "").strip():
        raise ServiceError("Explicit authorisation declaration is required before execution")
    scope = active_scope(session, assessment_id)
    if scope is None or not scope.targets: raise ServiceError("Assessment has no authorised scope")
    if a.execution_started_at is None:
        a.execution_started_at = datetime.now(timezone.utc)
    a.status = "running"; session.flush()
    audit(session, "assessment.execution_started", f"scope_version={scope.version} targets={scope.targets}",
          actor=actor, assessment_id=a.id)
    session.commit()
    prov = Provenance(assessment_id=a.id, source_type="engine", tool="bounded-assessment-engine",
                      tool_version="1.0.0", actor=actor)
    session.add(prov); session.flush(); session.commit()
    summary = {"targets": [], "requests": 0, "blocked": [], "coverage": {}}
    observations_for_ai = []
    with ExecutionBroker(session, a, scope, transport=transport, resolver=resolver) as broker:
        for target in scope.targets:
            asset = get_or_create_asset(session, a.id, target); session.commit()
            try:
                root = broker.fetch("discovery", target)
            except BrokerDenied as e:
                add_coverage(session, a.id, f"Discovery {target}", "blocked", str(e)); session.commit()
                summary["blocked"].append({"target": target, "reason": str(e)})
                continue
            except Exception as e:
                add_coverage(session, a.id, f"Discovery {target}", "blocked",
                             f"{type(e).__name__}: {e}"); session.commit()
                summary["blocked"].append({"target": target, "reason": f"{type(e).__name__}: {e}"})
                continue
            add_coverage(session, a.id, f"Discovery {target}", "tested",
                         f"HTTP {root.status_code}, {len(root.body)} bytes")
            obs = Observation(assessment_id=a.id, asset_id=asset.id, provenance_id=prov.id,
                              summary=f"GET {target} -> HTTP {root.status_code}",
                              detail=redact(f"headers={sorted(root.headers)} redirects={root.redirect_chain}"))
            session.add(obs); session.commit()
            observations_for_ai.append(obs.summary)
            headers = root.headers
            # Security headers
            for hname, label, sev, fix in SECURITY_HEADERS:
                present = hname in headers
                _record_check(session, a, asset, prov, f"header:{hname}",
                              f"Missing {label} header" if not present else f"{label} header present",
                              present, sev, fix,
                              f"{label}: {'present: ' + redact(headers.get(hname,''))[:200] if present else 'absent'} on {root.url}")
                add_coverage(session, a.id, f"{label} on {target}", "tested", "present" if present else "absent")
            # Frame protection via X-Frame-Options or CSP frame-ancestors
            frame_ok = "x-frame-options" in headers or "frame-ancestors" in headers.get("content-security-policy", "")
            _record_check(session, a, asset, prov, "header:frame-protection",
                          "Missing clickjacking protection (X-Frame-Options/frame-ancestors)" if not frame_ok
                          else "Clickjacking protection present", frame_ok, "medium",
                          "Set X-Frame-Options: DENY/SAMEORIGIN or CSP frame-ancestors.",
                          f"X-Frame-Options={redact(headers.get('x-frame-options','absent'))} CSP frame-ancestors={'yes' if 'frame-ancestors' in headers.get('content-security-policy','') else 'no'}")
            add_coverage(session, a.id, f"Clickjacking protection on {target}", "tested", "")
            # HSTS / TLS posture
            if urlparse(root.url).scheme == "https":
                present = "strict-transport-security" in headers
                _record_check(session, a, asset, prov, "header:hsts",
                              "Missing Strict-Transport-Security header" if not present else "HSTS header present",
                              present, "medium", "Set Strict-Transport-Security with a suitable max-age.",
                              f"HSTS {'present' if present else 'absent'} on {root.url}")
                add_coverage(session, a.id, f"HSTS on {target}", "tested", "")
            else:
                add_coverage(session, a.id, f"HSTS/TLS on {target}", "skipped",
                             "Target is HTTP; TLS checks not applicable. HTTP itself noted in coverage.")
                _record_check(session, a, asset, prov, "tls:http",
                              "Target served over plain HTTP", False, "medium",
                              "Serve over HTTPS and redirect HTTP to HTTPS.",
                              f"Final URL scheme is http: {root.url}")
            # Cookie flags
            cookies = headers.get("set-cookie", "")
            if cookies:
                for line in [c for c in cookies.split("\n") if c.strip()]:
                    name = line.split("=", 1)[0].strip()
                    low = line.lower()
                    missing = [f for f in ("httponly", "samesite") if f not in low]
                    if urlparse(root.url).scheme == "https" and "secure" not in low: missing.append("secure")
                    _record_check(session, a, asset, prov, f"cookie:{name}",
                                  f"Cookie {name} missing flags: {', '.join(missing)}" if missing
                                  else f"Cookie {name} flags present",
                                  not missing, "medium",
                                  "Set HttpOnly, SameSite, and Secure (on HTTPS) on cookies.",
                                  f"Set-Cookie {name}: flags present={[f for f in ('httponly','secure','samesite') if f in low]} missing={missing} (value redacted)")
                add_coverage(session, a.id, f"Cookie flags on {target}", "tested", "")
            else:
                add_coverage(session, a.id, f"Cookie flags on {target}", "skipped", "No Set-Cookie header on root response")
            # CORS
            acao = headers.get("access-control-allow-origin", "")
            cors_bad = acao.strip() == "*"
            _record_check(session, a, asset, prov, "cors:wildcard",
                          "CORS wildcard Access-Control-Allow-Origin" if cors_bad else "No CORS wildcard origin",
                          not cors_bad, "medium",
                          "Restrict Access-Control-Allow-Origin to trusted origins.",
                          f"Access-Control-Allow-Origin: {redact(acao) or 'absent'}")
            add_coverage(session, a.id, f"CORS on {target}", "tested", "")
            # Server banner
            banner = headers.get("server", "") or headers.get("x-powered-by", "")
            banner_bad = bool(re.search(r"\d+\.\d+", banner))
            _record_check(session, a, asset, prov, "banner:version",
                          "Server banner discloses version" if banner_bad else "No version banner disclosure",
                          not banner_bad, "low", "Remove version details from Server/X-Powered-By headers.",
                          f"Banner: {redact(banner) or 'absent'}")
            add_coverage(session, a.id, f"Server banner on {target}", "tested", "")
            # Directory listing indicator
            listing = bool(re.search(r"(?i)<title>\s*index of\s*/", root.text)) or "Index of /" in root.text[:5000]
            _record_check(session, a, asset, prov, "listing:root",
                          "Directory listing indicator on root page" if listing else "No directory listing on root page",
                          not listing, "medium", "Disable directory listing on the web server.",
                          f"Root body {'contains' if listing else 'does not contain'} directory-listing indicator")
            add_coverage(session, a.id, f"Directory listing on {target}", "tested", "")
            session.commit()
            # Discovery paths
            base = target if target.endswith("/") else target + "/"
            for check_id, path in (("robots", "robots.txt"), ("sitemap", "sitemap.xml"),
                                   ("openapi_discovery", "openapi.json"),
                                   ("openapi_discovery", ".well-known/openapi.json"),
                                   ("openapi_discovery", "swagger.json")):
                url = urljoin(base, path)
                try:
                    resp = broker.fetch(check_id, url)
                    kind = "api" if "openapi" in path or "swagger" in path else "web"
                    found_asset = get_or_create_asset(session, a.id, resp.url, kind=kind)
                    add_coverage(session, a.id, f"{path} on {target}", "tested", f"HTTP {resp.status_code}")
                    if resp.status_code == 200 and kind == "api":
                        Observation_ = Observation(assessment_id=a.id, asset_id=found_asset.id,
                                                   provenance_id=prov.id,
                                                   summary=f"API document found at {resp.url}",
                                                   detail=f"HTTP 200, {len(resp.body)} bytes")
                        session.add(Observation_); observations_for_ai.append(Observation_.summary)
                    session.commit()
                except BrokerDenied as e:
                    add_coverage(session, a.id, f"{path} on {target}", "blocked", str(e)); session.commit()
                except Exception as e:
                    add_coverage(session, a.id, f"{path} on {target}", "blocked", f"{type(e).__name__}: {e}")
                    session.commit()
            # Approval-class exposed path: plan + queue, never auto-execute
            git_url = urljoin(base, ".git/HEAD")
            existing_op = session.scalar(select(Operation).where(
                Operation.assessment_id == a.id, Operation.check_id == "exposed_path",
                Operation.url == git_url, Operation.status.in_(("pending_approval", "executed"))))
            if existing_op is None:
                op = Operation(assessment_id=a.id, check_id="exposed_path", url=git_url,
                               decision="approval_required", status="pending_approval",
                               detail="Sensitive exposed-path existence check requires human approval")
                session.add(op); session.flush()
                ap = Approval(assessment_id=a.id, kind="operation",
                              subject=json.dumps({"operation_id": op.id, "check_id": "exposed_path", "url": git_url}),
                              status="pending", requested_by="engine",
                              reason="Existence check for /.git/HEAD")
                session.add(ap); session.flush(); op.approval_id = ap.id
            add_coverage(session, a.id, f"Exposed .git/HEAD on {target}", "untested",
                         "Approval-required check queued; not executed without human approval")
            summary["targets"].append(target)
            session.commit()
        summary["requests"] = broker.requests_used
    if use_ai:
        suggestions, provider_name, error = ai_gateway.suggest_hypotheses(
            session, settings, a.id, observations_for_ai)
        summary["ai"] = {"provider": provider_name, "error": error, "suggestions": len(suggestions)}
        for s in suggestions:
            h = Hypothesis(assessment_id=a.id, statement=redact(s["statement"])[:500],
                           origin="ai", status="open")
            session.add(h)
        session.commit()
    add_coverage(session, a.id, "Authenticated areas", "untested",
                 "No credentials supplied; authenticated surface not tested")
    add_coverage(session, a.id, "Business logic / deep API testing", "untested",
                 "Out of V1 bounded-check scope")
    a.status = "completed"; session.commit()
    audit(session, "assessment.completed", f"requests={summary['requests']} targets={summary['targets']}",
          actor=actor, assessment_id=a.id)
    session.commit()
    rows = session.scalars(select(__import__("osep.models", fromlist=["CoverageItem"]).CoverageItem)
                           .where(__import__("osep.models", fromlist=["CoverageItem"]).CoverageItem.assessment_id == a.id)).all()
    summary["coverage"] = {s: sum(1 for r in rows if r.status == s)
                           for s in ("tested", "skipped", "blocked", "untested")}
    return summary

def execute_approved_operation(session, settings, operation_id, transport=None, resolver=None, actor="operator"):
    op = session.get(Operation, operation_id)
    if op is None: raise ServiceError("Operation not found")
    if op.decision == "denied":
        raise ServiceError("Denied operations cannot execute")
    if op.status == "executed":
        raise ServiceError("Operation already executed; approvals are single-use")
    if op.decision != "approval_required":
        raise ServiceError("Only approval-required operations execute through this path")
    approval = session.get(Approval, op.approval_id) if op.approval_id else None
    approved = bool(approval and approval.status == "approved")
    if not approved:
        raise ServiceError("Operation requires approved human approval before execution")
    # Approval must be bound to this exact operation/check/URL/assessment.
    try: subject = json.loads(approval.subject)
    except (ValueError, TypeError): subject = {}
    if (approval.kind != "operation" or approval.assessment_id != op.assessment_id
            or subject.get("operation_id") != op.id
            or subject.get("check_id") != op.check_id
            or subject.get("url") != op.url):
        raise ServiceError("Approval is not bound to this operation")
    from .models import Assessment
    a = session.get(Assessment, op.assessment_id)
    scope = active_scope(session, a.id)
    prov = Provenance(assessment_id=a.id, source_type="engine", tool="bounded-assessment-engine",
                      tool_version="1.0.0", actor=actor)
    session.add(prov); session.flush(); session.commit()
    asset = get_or_create_asset(session, a.id, op.url); session.commit()
    with ExecutionBroker(session, a, scope, transport=transport, resolver=resolver) as broker:
        resp = broker.fetch(op.check_id, op.url, approved=approved, requested_by=actor)
    exposed = resp.status_code == 200 and "ref:" in resp.text[:200]
    title = "Exposed .git/HEAD accessible" if exposed else "No exposed .git/HEAD found"
    finding = _record_check(session, a, asset, prov, "exposed:.git/HEAD", title, not exposed,
                            "high", "Block access to /.git/ in web server configuration.",
                            f"GET {op.url} -> HTTP {resp.status_code}; body starts with ref: {'yes' if 'ref:' in resp.text[:200] else 'no'} (content not stored)")
    op.status = "executed"; op.detail = f"HTTP {resp.status_code}"
    add_coverage(session, a.id, f"Exposed .git/HEAD on {op.url}", "tested", f"HTTP {resp.status_code}")
    audit(session, "operation.executed", f"operation={op.id} check={op.check_id} status={resp.status_code}",
          actor=actor, assessment_id=a.id)
    session.commit()
    return {"operation_id": op.id, "status_code": resp.status_code, "exposed": exposed,
            "finding_id": finding.id, "finding_state": finding.state}

def retest_finding(session, settings, finding_id, transport=None, resolver=None, actor="operator"):
    finding = session.get(Finding, finding_id)
    if finding is None: raise ServiceError("Finding not found")
    asset = session.get(Asset, finding.asset_id) if finding.asset_id else None
    if asset is None:
        ver = verify_finding(session, finding_id, "inconclusive",
                             "Finding has no asset URL to retest", actor=actor, method="retest")
        return {"outcome": "inconclusive", "verification_id": ver.id}
    from .models import Assessment
    a = session.get(Assessment, finding.assessment_id)
    scope = active_scope(session, a.id)
    with ExecutionBroker(session, a, scope, transport=transport, resolver=resolver) as broker:
        try:
            resp = broker.fetch("retest", asset.url, requested_by=actor)
        except BrokerDenied as e:
            ver = verify_finding(session, finding_id, "inconclusive",
                                 f"Retest blocked by policy: {e}", actor=actor, method="retest")
            return {"outcome": "inconclusive", "verification_id": ver.id}
    rule = finding.rule_id or ""
    present = None; evidence = f"Retest GET {resp.url} -> HTTP {resp.status_code}"
    if rule.startswith("header:"):
        hname = rule.split(":", 1)[1]
        if hname == "frame-protection":
            present = "x-frame-options" in resp.headers or "frame-ancestors" in resp.headers.get("content-security-policy", "")
        elif hname == "hsts":
            present = "strict-transport-security" in resp.headers
        else:
            present = hname in resp.headers
        evidence += f"; {hname} {'present' if present else 'absent'}"
    elif rule == "cors:wildcard":
        present = resp.headers.get("access-control-allow-origin", "").strip() != "*"
        evidence += f"; ACAO={redact(resp.headers.get('access-control-allow-origin','absent'))}"
    elif rule == "tls:http":
        present = urlparse(resp.url).scheme == "https"
    if present is None:
        ver = verify_finding(session, finding_id, "inconclusive",
                             "No deterministic retest rule for this finding; manual verification required",
                             actor=actor, method="retest", evidence_text=evidence)
        return {"outcome": "inconclusive", "verification_id": ver.id}
    outcome = "rejected" if present else "confirmed"
    ver = verify_finding(session, finding_id, outcome,
                         f"Retest: control {'now present — finding no longer reproduced' if present else 'still absent'}",
                         actor=actor, method="retest", evidence_text=evidence)
    return {"outcome": outcome, "verification_id": ver.id}
