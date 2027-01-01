# V1 Acceptance Report — 2026-12-30

Each condition mapped to executed evidence. Anything not executed is
marked Not verified, not assumed.

| Condition | Status | Evidence |
|---|---|---|
| Installs and starts from documented instructions | Verified | Fresh venv `pip install -e ".[dev]"`, `osep init-db`, `osep serve` loopback smoke: `/healthz` 200, dashboard 200 |
| Database and migrations work | Verified | Alembic 0001 from empty DB in tests + fresh venv; tables inspected |
| Evidence core functional | Verified | Models/invariants tests; content-addressed store verify; audit events |
| Engine A imports formats + provenance | Verified | JSON/JSONL/SARIF/CSV/ZAP/Nuclei tests; artefact SHA-256 preserved and verified |
| Findings not auto-confirmed from scanner claims | Verified | All imports Unverified; create-Confirmed raises; instruction-laden import stays Unverified |
| Engine B bounded operations | Verified | Local vulnerable app: expected Confirmed findings; clean app: no false Confirmed headers/CORS/cookie/listing; approval-required .git check queued, executed only after approval |
| Policy enforcement independent of AI | Verified | Policy tests incl. AI-requested exploit denied; no policy mutation surface; catalogue-only checks |
| Scope escape tests pass | Verified | Out-of-scope host/port/scheme, excluded path, private/DNS-rebinding resolver, redirect-to-out-of-scope blocked in broker |
| Evidence and audit history functional | Verified | Evidence/provenance/verification records in reports; policy/broker/import audit events |
| Web UI real workflows | Verified | TestClient workflow: create assessment, import, XSS escaping, CSRF rejection, Host guard, all main pages 200 |
| CLI workflows work | Verified | CLI test + real smoke: init-db/create/import/plan/run/list/export |
| Reports export correctly | Verified | HTML/JSON/CSV tests; CSV formula neutralisation; secret canary absent |
| AI-disabled mode works | Verified | Default disabled; engine/UI/CLI run without AI; provider failure degrades |
| Critical regression tests pass | Verified | 38 passed, 0 failed (pytest, 2026-12-30) |
| Documentation matches behaviour | Verified | Docs written against code; CLI/config references generated from source reading |
| Known limitations disclosed | Verified | README, PROJECT_STATUS, THREAT_MODEL, SECURITY_GUIDE |
| Dependency vulnerabilities | Verified | pip-audit: 15 found in initial pins → upgraded/re-pinned → none known |
| External scanner execution (ZAP/Nuclei) | Not in V1 | Disabled by design (no isolation); import adapters only, documented |
| Real cloud AI provider call | Not verified | No credentials/external call; failure modes tested with mock transport |
| Screenshots of UI | Not verified | No browser capture available; UI verified via TestClient + real HTTP smoke |
| Multi-user/authenticated deployment | Not in V1 | Loopback single-operator; documented |
| DNS IP-pinning | Not implemented | Residual rebinding window documented in THREAT_MODEL.md |

## Test inventory (38 tests, incl. 6 security-review regressions)

- test_foundation.py (8): config/env, migrations, authorisation required,
  scope amendment before/after execution, cannot-create-Confirmed,
  severity/confidence separation + verification lifecycle, evidence store
  traversal safety, audit recording.
- test_ingest.py (5): generic JSON provenance, all six formats,
  dedupe/conflict preservation, malicious/malformed inputs,
  instruction/secret-bearing import treated as data.
- test_policy_broker.py (7): out-of-scope/denied catalogue, private/DNS
  policy incl. rebinding + fail-closed, excluded paths/budget,
  no-authorisation denial, redirect escape blocked, broker budget,
  AI gets no extra rights.
- test_engine.py (5): vulnerable-app ground truth + approval execution,
  clean-app no false positives, plan/denied-cannot-execute, retest,
  coverage never claims secure.
- test_web_cli_ai_reports.py (7): UI workflow + CSRF, import + stored-XSS
  escaping + secret canary, Host guard, CLI end-to-end, AI disabled/
  failure, AI structured output + redaction, reports + CSV formula.

## How to run

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/osep init-db
.venv/bin/osep serve   # http://127.0.0.1:8765
.venv/bin/python -m pytest -q
```
