from __future__ import annotations
import csv, io, json
from jinja2 import Environment
from sqlalchemy import select
from .models import (Approval, Asset, Assessment, AuditEvent, CoverageItem, Evidence,
                     Finding, Hypothesis, ImportRecord, Observation, Provenance, Verification)
from .security import csv_safe_cell, redact
from .services import ServiceError, active_scope

def build_report(session, assessment_id, product_name="Open Security Evidence Platform"):
    a = session.get(Assessment, assessment_id)
    if a is None: raise ServiceError("Assessment not found")
    scope = active_scope(session, assessment_id)
    def rows(model):
        return session.scalars(select(model).where(model.assessment_id == assessment_id)
                               .order_by(model.id)).all()
    findings = rows(Finding); coverage = rows(CoverageItem)
    report = {
        "product": product_name,
        "assessment": {"id": a.id, "name": a.name, "description": redact(a.description),
                       "authorisation": redact(a.authorisation), "status": a.status,
                       "execution_started_at": a.execution_started_at.isoformat() if a.execution_started_at else None,
                       "created_at": a.created_at.isoformat() if a.created_at else None},
        "scope": None if scope is None else {
            "version": scope.version, "targets": scope.targets,
            "excluded_paths": scope.excluded_paths, "allow_private": scope.allow_private,
            "max_requests": scope.max_requests, "max_concurrency": scope.max_concurrency},
        "assets": [{"id": x.id, "url": x.url, "kind": x.kind} for x in rows(Asset)],
        "findings": [{"id": f.id, "title": f.title, "description": redact(f.description),
                      "severity": f.severity, "confidence": f.confidence, "state": f.state,
                      "rule_id": f.rule_id, "cwe": f.cwe, "remediation": redact(f.remediation),
                      "asset_id": f.asset_id} for f in findings],
        "observations": [{"id": o.id, "summary": redact(o.summary), "detail": redact(o.detail),
                          "conflict": o.conflict, "finding_id": o.finding_id} for o in rows(Observation)],
        "hypotheses": [{"id": h.id, "statement": redact(h.statement), "origin": h.origin,
                        "status": h.status, "finding_id": h.finding_id} for h in rows(Hypothesis)],
        "evidence": [{"id": e.id, "kind": e.kind, "title": redact(e.title),
                      "content": redact(e.content), "artefact_sha256": e.artefact_sha256,
                      "finding_id": e.finding_id} for e in rows(Evidence)],
        "verifications": [{"id": v.id, "finding_id": v.finding_id, "outcome": v.outcome,
                           "method": v.method, "reason": redact(v.reason), "actor": v.actor}
                          for v in rows(Verification)],
        "provenance": [{"id": p.id, "source_type": p.source_type, "tool": p.tool,
                        "tool_version": p.tool_version, "artefact_sha256": p.artefact_sha256,
                        "actor": p.actor, "detail": redact(p.detail)} for p in rows(Provenance)],
        "imports": [{"id": i.id, "filename": i.filename, "format": i.format,
                     "artefact_sha256": i.artefact_sha256, "record_count": i.record_count,
                     "tool": i.tool, "tool_version": i.tool_version} for i in rows(ImportRecord)],
        "approvals": [{"id": x.id, "kind": x.kind, "status": x.status, "subject": redact(x.subject),
                       "requested_by": x.requested_by, "decided_by": x.decided_by} for x in rows(Approval)],
        "coverage": [{"area": c.area, "status": c.status, "detail": redact(c.detail)} for c in coverage],
        "coverage_summary": {s: sum(1 for c in coverage if c.status == s)
                             for s in ("tested", "skipped", "blocked", "untested")},
        "audit_events": [{"id": e.id, "actor": e.actor, "action": e.action,
                          "detail": redact(e.detail)} for e in rows(AuditEvent)],
        "limitations": [
            "Imported scanner claims start Unverified and are not confirmed vulnerabilities.",
            "Absence of a finding is not proof the system is secure; see coverage for untested areas.",
            "External scanner execution (ZAP/Nuclei binaries) is disabled in V1; report import only.",
            "Bounded checks are low-risk GET/HEAD/OPTIONS only; no exploitation or destructive testing.",
        ],
    }
    return report

_HTML = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>{{ report.assessment.name }} — {{ report.product }} report</title>
<style>body{font-family:system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem;line-height:1.5}
table{border-collapse:collapse;width:100%}th,td{border:1px solid #ccc;padding:.4rem;text-align:left;vertical-align:top}
code{word-break:break-all}</style></head><body>
<h1>{{ report.assessment.name }}</h1>
<p><strong>Product:</strong> {{ report.product }} (working name) ·
<strong>Status:</strong> {{ report.assessment.status }}</p>
<p><strong>Authorisation:</strong> {{ report.assessment.authorisation }}</p>
{% if report.scope %}<p><strong>Scope v{{ report.scope.version }}:</strong>
{{ report.scope.targets | join(', ') }}</p>{% endif %}
<h2>Coverage</h2>
<p>Tested {{ report.coverage_summary.tested }} · Skipped {{ report.coverage_summary.skipped }} ·
Blocked {{ report.coverage_summary.blocked }} · Untested {{ report.coverage_summary.untested }}.
Untested areas are not proven secure.</p>
<table><tr><th>Area</th><th>Status</th><th>Detail</th></tr>
{% for c in report.coverage %}<tr><td>{{ c.area }}</td><td>{{ c.status }}</td><td>{{ c.detail }}</td></tr>{% endfor %}
</table>
<h2>Findings</h2>
<table><tr><th>Title</th><th>Severity</th><th>Confidence</th><th>State</th><th>Rule</th><th>Remediation</th></tr>
{% for f in report.findings %}<tr><td>{{ f.title }}</td><td>{{ f.severity }}</td><td>{{ f.confidence }}</td>
<td>{{ f.state }}</td><td>{{ f.rule_id }}</td><td>{{ f.remediation }}</td></tr>{% endfor %}
</table>
<h2>Imports &amp; provenance</h2>
<ul>{% for i in report.imports %}<li>{{ i.filename }} ({{ i.format }}, {{ i.tool }} {{ i.tool_version }},
{{ i.record_count }} records) SHA-256 <code>{{ i.artefact_sha256 }}</code></li>{% endfor %}</ul>
<h2>Limitations</h2><ul>{% for l in report.limitations %}<li>{{ l }}</li>{% endfor %}</ul>
</body></html>"""

def report_html(report) -> str:
    env = Environment(autoescape=True)
    return env.from_string(_HTML).render(report=report)

def report_json(report) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False)

def findings_csv(report) -> str:
    buf = io.StringIO(); w = csv.writer(buf)
    w.writerow(["id", "title", "severity", "confidence", "state", "rule_id", "cwe", "remediation"])
    for f in report["findings"]:
        w.writerow([csv_safe_cell(f[k]) for k in
                    ("id", "title", "severity", "confidence", "state", "rule_id", "cwe", "remediation")])
    return buf.getvalue()
