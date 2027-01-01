# Project Status — Open Security Evidence Platform (working name)

Last updated: 2026-12-30. Phase: **V1 implemented and verified locally.**
Owner authorised autonomous end-to-end implementation on 2026-12-30.
No commit/push/publish, no public deployment, no external targets.

## What exists now

- Modular Python monolith in `src/osep/` (config, models, services, scope,
  policy, broker, ingest, assess, ai, reports, web, cli, evidence_store,
  audit, security, db) with Jinja2 UI templates and CSS.
- Foundation: configurable product name, env config, loopback bind default,
  SQLAlchemy models for Assessment/Scope/Asset/Observation/Hypothesis/
  Finding/Evidence/Verification/Provenance/Approval/AuditEvent (+ Operation,
  CoverageItem, ImportRecord), Alembic migration 0001, content-addressed
  evidence store (SHA-256), append-only audit service, scope immutability
  with amendment+approval flow, authorisation declaration required.
- Engine A: JSON/JSONL/SARIF/CSV importers + ZAP JSON and Nuclei JSONL
  report adapters (import-only), hostile-input limits, artefact
  preservation+hash, provenance, dedupe with conflict preservation, manual
  evidence, HTML/JSON/CSV report export with CSV formula neutralisation,
  secret redaction.
- Policy + broker: deterministic Allowed/Approval/Denied controller,
  scheme/host/port/path scope, DNS/private-IP fail-closed policy, redirect
  re-validation per hop, budgets, rate limit, timeouts, response caps,
  approval workflow, audit records. No shell/subprocess path exists.
- Engine B: plan creation, discovery (root/robots/sitemap/OpenAPI paths),
  low-risk checks (headers, cookie flags, CORS, banner, directory listing,
  TLS posture), deterministic hypotheses verified/rejected from evidence,
  approval queue for exposed-path check, coverage tracking, retest.
- AI gateway: disabled by default; Ollama local provider and cloud provider
  behind explicit config, redaction/minimisation, structured-output
  validation, failure degradation. Core works AI-disabled.
- Web UI: dashboard (real counts), assessments, new/scope, assets, imports,
  findings/detail, evidence history, verifications, approval queue,
  coverage, report export, settings. CSRF + Host/Origin checks, escaped
  output, security headers.
- CLI: init-db/migrate, create-assessment, list-assessments, import,
  manual-evidence, list-findings, plan, run-assessment, list-approvals,
  decide-approval, execute-operation, retest, export-report, serve.
- Docs: README, INSTALL/CONFIGURATION/CLI/SECURITY_GUIDE, LICENCE_AUDIT,
  ACCEPTANCE, CONTRIBUTING, CODE_OF_CONDUCT, SECURITY, CHANGELOG, LICENSE
  (Apache-2.0), NOTICE (name/copyright holder TBD, stated plainly),
  example fixtures in `examples/`.

## Verification executed (2026-12-30)

- Test suite: **38 passed** (pytest) covering foundation/migrations,
  invariants, scope immutability, all import formats, malicious imports,
  dedupe/conflicts, policy/DNS/redirect/budgets, Engine B against local
  vulnerable + clean apps with ground truth, approval execution, retest,
  UI workflow/CSRF/XSS/Host guard, CLI end-to-end, AI disabled/failure/
  structured output/redaction, reports/CSV formula/secret canaries.
- Fresh venv install from documented instructions + `init-db` migration +
  full suite in fresh venv: 38 passed.
- Real startup smoke: CLI create/import/plan/run/export against a local
  vulnerable test app; `osep serve` on loopback, `/healthz` 200,
  dashboard 200.
- pip-audit: initially 15 known vulnerabilities in old pins; dependencies
  upgraded/re-pinned; re-run: no known vulnerabilities found.

## Known limitations

- External scanner execution disabled (import-only adapters); no Docker.
- DNS validated at policy time, connections not IP-pinned (residual
  rebinding window documented in THREAT_MODEL.md).
- UI has no user authentication; loopback-only by default.
- Evidence not encrypted at rest. No screenshots captured (no browser
  capture in this environment; UI verified via TestClient + real HTTP).
- Final name and copyright holder pending owner decision.
- Not published/pushed; no Git repository initialised by the agent.

## Baseline lock (2026-12-30)

V1 above is the approved engineering baseline (source export SHA-256
c2abc93a67e7c2dc1878a825e5ddab1c161e3f301428e188613b2c946a5e95a9).
V1.1 plan prepared in docs/V1_1_PLAN.md; no V1.1 implementation started.
Baseline test re-run at plan time: 38 passed, 3 warnings.

## V1.1 progress

- P0.3 Migration and data-safety proof: **complete** (2026-12-30).
  Added `src/osep/backup.py` + CLI `backup`/`restore`/`verify-integrity`;
  7 new tests in tests/test_data_safety.py; full suite 45 passed.
  Real CLI rehearsal executed (init-db -> create -> import -> backup ->
  restore to fresh dir -> verify-integrity ok -> assessment listed).
  Remaining P0: DNS rebinding window, UI auth, importer fuzzing.
- P0.1 DNS rebinding design spike: **complete, implementation not started**
  (2026-12-30). Report docs/P0_1_DNS_SPIKE.md. Current path reproduced:
  policy validates one IP, httpx re-resolves at connect (rebinding window
  open). IP-pinned prototype passed 10/10 local tests (IPv4/IPv6, SNI,
  Host, cert mismatch fail-closed, redirect revalidation). Recommendation:
  implement IP-pinned transport; awaiting owner approval. No production
  code changed during spike; suite 45 passed before and after.
