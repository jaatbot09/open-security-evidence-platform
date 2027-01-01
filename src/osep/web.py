from __future__ import annotations
from pathlib import Path
from urllib.parse import quote
from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, select
from . import assess as engine
from .ai import get_provider
from .config import Settings
from .db import make_session_factory
from .ingest import import_report
from .models import (Approval, Asset, Assessment, CoverageItem, Evidence, Finding,
                     ImportRecord, Observation, Operation, Verification)
from .reports import build_report, findings_csv, report_html, report_json
from .security import csrf_ok, csrf_token_valid, sign_csrf_token
from .services import (ServiceError, active_scope, amend_scope, create_assessment,
                       decide_approval, manual_evidence, verify_finding)

BASE = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=str(BASE / "templates"))

def create_app(settings=None, session_factory=None):
    settings = settings or Settings.from_env()
    if session_factory is None:
        from .db import init_db
        session_factory, _engine = init_db(settings)
    app = FastAPI(title=settings.product_name)
    app.state.settings = settings
    app.state.session_factory = session_factory
    app.mount("/static", StaticFiles(directory=str(BASE / "static")), name="static")

    @app.middleware("http")
    async def host_origin_guard(request: Request, call_next):
        host = (request.headers.get("host") or "").split(":")[0].strip("[]").lower()
        if not host or host not in settings.allowed_hosts:
            return PlainTextResponse("Host not allowed", status_code=400)
        if request.method == "POST":
            length = request.headers.get("content-length")
            if length and length.isdigit() and int(length) > settings.max_import_bytes + 1024 * 1024:
                return PlainTextResponse("Request body too large", status_code=413)
            origin = request.headers.get("origin")
            if origin:
                from urllib.parse import urlparse
                parsed = urlparse(origin)
                # Exact origin match incl. port: another localhost app on a
                # different port is a different origin.
                if (parsed.hostname or "").lower() != host or \
                        (parsed.port or (443 if parsed.scheme == "https" else 80)) != \
                        int((request.headers.get("host") or "").rsplit(":", 1)[-1]
                            if ":" in (request.headers.get("host") or "") else 80):
                    return PlainTextResponse("Origin not allowed", status_code=403)
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self'"
        return response

    def session():
        return session_factory()

    def render(request, template, context, status_code=200):
        secret = settings.csrf_secret()
        existing = request.cookies.get("osep_csrf")
        token = existing if csrf_token_valid(secret, existing) else sign_csrf_token(secret)
        ctx = {"request": request, "product_name": settings.product_name,
               "ai_provider": get_provider(settings).name, "csrf_token": token,
               "title": context.get("title", settings.product_name),
               "message": request.query_params.get("message", ""),
               "error": request.query_params.get("error", ""), **context}
        resp = templates.TemplateResponse(request, template, ctx, status_code=status_code)
        resp.set_cookie("osep_csrf", token, httponly=True, samesite="strict", path="/")
        return resp

    def check_csrf(request, supplied):
        cookie = request.cookies.get("osep_csrf")
        return csrf_token_valid(settings.csrf_secret(), cookie) and csrf_ok(cookie, supplied)

    def redirect(url):
        return RedirectResponse(url, status_code=303)

    @app.get("/", response_class=HTMLResponse)
    def dashboard(request: Request):
        with session() as s:
            counts = {
                "assessments": s.scalar(select(func.count(Assessment.id))) or 0,
                "findings": s.scalar(select(func.count(Finding.id))) or 0,
                "confirmed": s.scalar(select(func.count(Finding.id)).where(Finding.state == "Confirmed")) or 0,
                "unverified": s.scalar(select(func.count(Finding.id)).where(Finding.state == "Unverified")) or 0,
                "pending_approvals": s.scalar(select(func.count(Approval.id)).where(Approval.status == "pending")) or 0,
                "imports": s.scalar(select(func.count(ImportRecord.id))) or 0,
            }
            assessments = s.scalars(select(Assessment).order_by(Assessment.id.desc()).limit(10)).all()
            return render(request, "dashboard.html",
                          {"title": "Dashboard", "counts": counts, "assessments": assessments})

    @app.get("/assessments", response_class=HTMLResponse)
    def assessments_list(request: Request):
        with session() as s:
            rows = s.scalars(select(Assessment).order_by(Assessment.id.desc())).all()
            return render(request, "assessments.html", {"title": "Assessments", "assessments": rows})

    @app.get("/assessments/new", response_class=HTMLResponse)
    def assessment_new(request: Request):
        return render(request, "assessment_new.html", {"title": "New assessment"})

    @app.post("/assessments/new")
    def assessment_create(request: Request, csrf_token: str = Form(""), name: str = Form(...),
                          description: str = Form(""), authorisation: str = Form(...),
                          targets: str = Form(...), excluded_paths: str = Form(""),
                          allow_private: str = Form(""), max_requests: int = Form(200)):
        if not check_csrf(request, csrf_token):
            return PlainTextResponse("CSRF check failed", status_code=403)
        try:
            with session() as s:
                a = create_assessment(
                    s, name, authorisation,
                    [t.strip() for t in targets.splitlines() if t.strip()],
                    description=description, allow_private=allow_private == "1",
                    excluded_paths=[p.strip() for p in excluded_paths.splitlines() if p.strip()],
                    max_requests=max_requests)
                return redirect(f"/assessments/{a.id}?message=Assessment+created")
        except ServiceError as e:
            return redirect(f"/assessments/new?error={quote(str(e)[:200])}")

    @app.get("/assessments/{assessment_id}", response_class=HTMLResponse)
    def assessment_detail(request: Request, assessment_id: int):
        with session() as s:
            a = s.get(Assessment, assessment_id)
            if a is None: return PlainTextResponse("Assessment not found", status_code=404)
            scope = active_scope(s, assessment_id)
            findings = s.scalars(select(Finding).where(Finding.assessment_id == assessment_id)
                                 .order_by(Finding.id.desc())).all()
            assets = s.scalars(select(Asset).where(Asset.assessment_id == assessment_id)).all()
            imports = s.scalars(select(ImportRecord).where(ImportRecord.assessment_id == assessment_id)
                                .order_by(ImportRecord.id.desc())).all()
            coverage = s.scalars(select(CoverageItem).where(CoverageItem.assessment_id == assessment_id)
                                 .order_by(CoverageItem.id.desc()).limit(200)).all()
            summary = {st: sum(1 for c in coverage if c.status == st)
                       for st in ("tested", "skipped", "blocked", "untested")}
            return render(request, "assessment_detail.html",
                          {"title": a.name, "a": a, "scope": scope, "findings": findings,
                           "assets": assets, "imports": imports, "coverage": coverage,
                           "coverage_summary": summary})

    @app.post("/assessments/{assessment_id}/scope")
    def scope_amend(request: Request, assessment_id: int, csrf_token: str = Form(""),
                    targets: str = Form(...), reason: str = Form("")):
        if not check_csrf(request, csrf_token):
            return PlainTextResponse("CSRF check failed", status_code=403)
        try:
            with session() as s:
                result = amend_scope(s, assessment_id,
                                     [t.strip() for t in targets.splitlines() if t.strip()], reason=reason)
            msg = "Scope+amendment+pending+approval" if result["status"] == "pending_approval" else "Scope+amended"
            return redirect(f"/assessments/{assessment_id}?message={msg}")
        except ServiceError as e:
            return redirect(f"/assessments/{assessment_id}?error={quote(str(e)[:200])}")

    @app.post("/assessments/{assessment_id}/plan")
    def plan(request: Request, assessment_id: int, csrf_token: str = Form("")):
        if not check_csrf(request, csrf_token):
            return PlainTextResponse("CSRF check failed", status_code=403)
        try:
            with session() as s: ops = engine.create_plan(s, assessment_id)
            return redirect(f"/approvals?message=Plan+created:+{len(ops)}+operations")
        except ServiceError as e:
            return redirect(f"/assessments/{assessment_id}?error={quote(str(e)[:200])}")

    @app.post("/assessments/{assessment_id}/run")
    def run(request: Request, assessment_id: int, csrf_token: str = Form(""), use_ai: str = Form("")):
        if not check_csrf(request, csrf_token):
            return PlainTextResponse("CSRF check failed", status_code=403)
        try:
            with session() as s:
                summary = engine.run_assessment(s, settings, assessment_id, use_ai=use_ai == "1")
            return redirect(f"/assessments/{assessment_id}?message=Run+complete:+{summary['requests']}+requests")
        except ServiceError as e:
            return redirect(f"/assessments/{assessment_id}?error={quote(str(e)[:200])}")

    @app.post("/assessments/{assessment_id}/import")
    async def import_upload(request: Request, assessment_id: int, csrf_token: str = Form(""),
                            format: str = Form(""), file: UploadFile = File(...)):
        if not check_csrf(request, csrf_token):
            return PlainTextResponse("CSRF check failed", status_code=403)
        data = await file.read(settings.max_import_bytes + 1)
        try:
            with session() as s:
                result = import_report(s, settings, assessment_id, file.filename or "upload",
                                       data, fmt=format or None)
            return redirect(f"/assessments/{assessment_id}?message=Imported+{result['records']}+records;"
                            f"+{result['created']}+new,+{result['duplicates']}+duplicates")
        except ServiceError as e:
            return redirect(f"/assessments/{assessment_id}?error={quote(str(e)[:200])}")

    @app.post("/assessments/{assessment_id}/manual")
    def manual(request: Request, assessment_id: int, csrf_token: str = Form(""),
               title: str = Form(...), content: str = Form(...), asset_url: str = Form(""),
               severity: str = Form("unknown")):
        if not check_csrf(request, csrf_token):
            return PlainTextResponse("CSRF check failed", status_code=403)
        try:
            with session() as s:
                f = manual_evidence(s, assessment_id, title, content, asset_url=asset_url, severity=severity)
            return redirect(f"/findings/{f.id}?message=Manual+evidence+added+(Unverified)")
        except ServiceError as e:
            return redirect(f"/assessments/{assessment_id}?error={quote(str(e)[:200])}")

    @app.get("/findings", response_class=HTMLResponse)
    def findings_list(request: Request):
        with session() as s:
            rows = s.scalars(select(Finding).order_by(Finding.id.desc()).limit(500)).all()
            return render(request, "findings.html", {"title": "Findings", "findings": rows})

    @app.get("/findings/{finding_id}", response_class=HTMLResponse)
    def finding_detail(request: Request, finding_id: int):
        with session() as s:
            f = s.get(Finding, finding_id)
            if f is None: return PlainTextResponse("Finding not found", status_code=404)
            observations = s.scalars(select(Observation).where(Observation.finding_id == finding_id)).all()
            evidence = s.scalars(select(Evidence).where(Evidence.finding_id == finding_id)).all()
            verifications = s.scalars(select(Verification).where(Verification.finding_id == finding_id)).all()
            return render(request, "finding_detail.html",
                          {"title": f.title, "f": f, "observations": observations,
                           "evidence": evidence, "verifications": verifications})

    @app.post("/findings/{finding_id}/verify")
    def verify(request: Request, finding_id: int, csrf_token: str = Form(""),
               outcome: str = Form(...), reason: str = Form(...), evidence_text: str = Form("")):
        if not check_csrf(request, csrf_token):
            return PlainTextResponse("CSRF check failed", status_code=403)
        try:
            with session() as s:
                verify_finding(s, finding_id, outcome, reason, evidence_text=evidence_text)
            return redirect(f"/findings/{finding_id}?message=Verification+recorded")
        except ServiceError as e:
            return redirect(f"/findings/{finding_id}?error={quote(str(e)[:200])}")

    @app.post("/findings/{finding_id}/retest")
    def retest(request: Request, finding_id: int, csrf_token: str = Form("")):
        if not check_csrf(request, csrf_token):
            return PlainTextResponse("CSRF check failed", status_code=403)
        try:
            with session() as s:
                result = engine.retest_finding(s, settings, finding_id)
            return redirect(f"/findings/{finding_id}?message=Retest+outcome:+{result['outcome']}")
        except ServiceError as e:
            return redirect(f"/findings/{finding_id}?error={quote(str(e)[:200])}")

    @app.get("/approvals", response_class=HTMLResponse)
    def approvals_list(request: Request):
        with session() as s:
            approvals = s.scalars(select(Approval).order_by(Approval.id.desc()).limit(200)).all()
            operations = s.scalars(select(Operation).order_by(Operation.id.desc()).limit(200)).all()
            return render(request, "approvals.html",
                          {"title": "Approval queue", "approvals": approvals, "operations": operations})

    @app.post("/approvals/{approval_id}/decide")
    def approval_decide(request: Request, approval_id: int, csrf_token: str = Form(""),
                        approve: str = Form("0")):
        if not check_csrf(request, csrf_token):
            return PlainTextResponse("CSRF check failed", status_code=403)
        try:
            with session() as s: decide_approval(s, approval_id, approve == "1")
            return redirect("/approvals?message=Decision+recorded")
        except ServiceError as e:
            return redirect(f"/approvals?error={quote(str(e)[:200])}")

    @app.post("/operations/{operation_id}/execute")
    def operation_execute(request: Request, operation_id: int, csrf_token: str = Form("")):
        if not check_csrf(request, csrf_token):
            return PlainTextResponse("CSRF check failed", status_code=403)
        try:
            with session() as s:
                result = engine.execute_approved_operation(s, settings, operation_id)
            return redirect(f"/approvals?message=Operation+executed:+HTTP+{result['status_code']}")
        except ServiceError as e:
            return redirect(f"/approvals?error={quote(str(e)[:200])}")

    @app.get("/settings", response_class=HTMLResponse)
    def settings_page(request: Request):
        return render(request, "settings.html", {"title": "Settings", "settings": settings})

    @app.get("/assessments/{assessment_id}/report.json")
    def export_json(assessment_id: int):
        with session() as s:
            try: report = build_report(s, assessment_id, settings.product_name)
            except ServiceError as e: return PlainTextResponse(str(e), status_code=404)
            return PlainTextResponse(report_json(report), media_type="application/json",
                                     headers={"Content-Disposition": f'attachment; filename="assessment-{assessment_id}-report.json"'})

    @app.get("/assessments/{assessment_id}/report.html")
    def export_html(assessment_id: int):
        with session() as s:
            try: report = build_report(s, assessment_id, settings.product_name)
            except ServiceError as e: return PlainTextResponse(str(e), status_code=404)
            return HTMLResponse(report_html(report),
                                headers={"Content-Disposition": f'attachment; filename="assessment-{assessment_id}-report.html"'})

    @app.get("/assessments/{assessment_id}/findings.csv")
    def export_csv(assessment_id: int):
        with session() as s:
            try: report = build_report(s, assessment_id, settings.product_name)
            except ServiceError as e: return PlainTextResponse(str(e), status_code=404)
            return PlainTextResponse(findings_csv(report), media_type="text/csv",
                                     headers={"Content-Disposition": f'attachment; filename="assessment-{assessment_id}-findings.csv"'})

    @app.get("/healthz")
    def healthz():
        return JSONResponse({"status": "ok", "product": settings.product_name,
                             "ai_provider": get_provider(settings).name})
    return app

app = None  # created lazily by CLI serve to avoid side effects on import
