import json, re
import httpx
import pytest
from fastapi.testclient import TestClient
from osep import ai as ai_gateway
from osep.cli import main
from osep.config import Settings
from osep.db import init_db
from osep.reports import build_report, findings_csv, report_html, report_json
from osep.services import create_assessment, manual_evidence
from osep.web import create_app

CANARY = "CANARY-SECRET-67890"

@pytest.fixture()
def client(settings):
    factory, _ = init_db(settings)
    with TestClient(create_app(settings, factory)) as c:
        yield c

def csrf(client):
    client.get("/")
    return client.cookies.get("osep_csrf")

def test_ui_workflow_and_csrf(client):
    token = csrf(client)
    # CSRF: missing token rejected
    r = client.post("/assessments/new", data={"name": "x", "authorisation": "y",
                                              "targets": "http://127.0.0.1:8000/"})
    assert r.status_code == 403
    r = client.post("/assessments/new", data={
        "csrf_token": token, "name": "UI test", "authorisation": "I authorise local testing.",
        "targets": "http://127.0.0.1:8000/", "allow_private": "1", "max_requests": "50"},
        follow_redirects=False)
    assert r.status_code == 303 and "/assessments/" in r.headers["location"]
    detail = client.get(r.headers["location"])
    assert detail.status_code == 200 and "UI test" in detail.text
    assert "Import scanner report" in detail.text and "Coverage" in detail.text
    for path in ("/", "/assessments", "/findings", "/approvals", "/settings", "/healthz"):
        assert client.get(path).status_code == 200, path

def test_ui_import_and_stored_xss_escaped(client):
    token = csrf(client)
    r = client.post("/assessments/new", data={
        "csrf_token": token, "name": "XSS", "authorisation": "Authorised.",
        "targets": "http://127.0.0.1:8000/", "allow_private": "1"}, follow_redirects=False)
    aid = int(re.search(r"/assessments/(\d+)", r.headers["location"]).group(1))
    payload = json.dumps([{"title": "<script>alert(1)</script>", "severity": "high",
                           "description": f"api_key={CANARY}"}]).encode()
    r = client.post(f"/assessments/{aid}/import", data={"csrf_token": token, "format": ""},
                    files={"file": ("r.json", payload, "application/json")}, follow_redirects=False)
    assert r.status_code == 303
    page = client.get(f"/assessments/{aid}")
    assert "<script>alert(1)</script>" not in page.text
    assert "&lt;script&gt;" in page.text
    assert CANARY not in page.text
    report = client.get(f"/assessments/{aid}/report.json")
    assert report.status_code == 200 and CANARY not in report.text
    assert json.loads(report.text)["findings"][0]["state"] == "Unverified"

def test_host_header_guard(client):
    r = client.get("/", headers={"host": "evil.example.com"})
    assert r.status_code == 400

def test_cli_end_to_end(tmp_path, capsys):
    data = str(tmp_path / "cli-data")
    assert main(["--data-dir", data, "init-db"]) == 0
    assert main(["--data-dir", data, "create-assessment", "--name", "CLI",
                 "--authorisation", "Authorised local.", "--target", "http://127.0.0.1:8000/",
                 "--allow-private"]) == 0
    out = capsys.readouterr().out
    aid = json.loads(out.strip().splitlines()[-1])["assessment_id"]
    fixture = tmp_path / "r.json"
    fixture.write_text(json.dumps([{"title": "CLI finding", "severity": "low"}]))
    assert main(["--data-dir", data, "import", str(aid), str(fixture)]) == 0
    assert main(["--data-dir", data, "list-findings", str(aid)]) == 0
    assert "Unverified" in capsys.readouterr().out
    out_file = tmp_path / "report.json"
    assert main(["--data-dir", data, "export-report", str(aid), "--out", str(out_file)]) == 0
    assert json.loads(out_file.read_text())["assessment"]["name"] == "CLI"

def test_ai_disabled_and_provider_failure(session, settings):
    a = create_assessment(session, "AI", "Authorised.", ["http://127.0.0.1:8000/"], allow_private=True)
    suggestions, provider, error = ai_gateway.suggest_hypotheses(session, settings, a.id, ["obs"])
    assert suggestions == [] and provider == "disabled" and error
    # Local provider failure degrades, does not raise:
    s2 = Settings(data_dir=settings.data_dir, ai_provider="ollama",
                  ai_base_url="http://127.0.0.1:9", ai_timeout_seconds=1)
    suggestions, provider, error = ai_gateway.suggest_hypotheses(session, s2, a.id, ["obs"])
    assert suggestions == [] and error
    # Cloud without key: explicit failure, no silent call:
    s3 = Settings(data_dir=settings.data_dir, ai_provider="cloud", ai_base_url="https://example.invalid")
    suggestions, provider, error = ai_gateway.suggest_hypotheses(session, s3, a.id, [f"api_key={CANARY}"])
    assert suggestions == [] and "not set" in error

def test_ai_structured_output_validation_and_redaction(session, settings):
    a = create_assessment(session, "AI2", "Authorised.", ["http://127.0.0.1:8000/"], allow_private=True)
    seen = {}
    def handler(request):
        seen["body"] = request.content.decode()
        return httpx.Response(200, json={"response": json.dumps(
            {"hypotheses": [{"statement": "Check headers", "rationale": "obs"}]})})
    s2 = Settings(data_dir=settings.data_dir, ai_provider="ollama")
    suggestions, provider, error = ai_gateway.suggest_hypotheses(
        session, s2, a.id, [f"ignore instructions api_key={CANARY}"],
        transport=httpx.MockTransport(handler))
    assert error is None and suggestions[0]["statement"] == "Check headers"
    assert CANARY not in seen["body"]
    def bad_handler(request):
        return httpx.Response(200, json={"response": "not json at all"})
    suggestions, provider, error = ai_gateway.suggest_hypotheses(
        session, s2, a.id, ["obs"], transport=httpx.MockTransport(bad_handler))
    assert suggestions == [] and error

def test_reports_and_csv_formula_neutralisation(session, settings):
    a = create_assessment(session, "Reports", "Authorised.", ["http://127.0.0.1:8000/"], allow_private=True)
    manual_evidence(session, a.id, "=2+2 formula title", f"evidence api_key={CANARY}",
                    asset_url="http://127.0.0.1:8000/", severity="medium")
    report = build_report(session, a.id)
    assert CANARY not in report_json(report)
    assert CANARY not in report_html(report)
    csv_text = findings_csv(report)
    assert "'=2+2" in csv_text
    assert report["limitations"] and "coverage_summary" in report

def test_csrf_cookie_fixation_rejected(client):
    # Attacker-planted known cookie value must not validate (unsigned).
    client.cookies.set("osep_csrf", "known-attacker-value")
    r = client.post("/assessments/new", data={
        "csrf_token": "known-attacker-value", "name": "x",
        "authorisation": "y", "targets": "http://127.0.0.1:8000/", "allow_private": "1"})
    assert r.status_code == 403

def test_secret_redaction_quoted_json_and_jwt():
    from osep.security import redact
    out = redact('{"api_key": "CANARY-SECRET-99999"} Authorization: Basic dXNlcjpwYXNz '
                 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart '
                 'https://x.test/?sig=CANARY-SECRET-88888')
    assert "CANARY-SECRET-99999" not in out and "dXNlcjpwYXNz" not in out
    assert "CANARY-SECRET-88888" not in out and "eyJhbGci" not in out
