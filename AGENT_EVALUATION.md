# Agent Evaluation Log — Muse

Honest record of work on this project. Entries are added per phase/task.
No self-assigned scores; only observed results.

## 2026-12-30 — Phase 0 audit and plan

- Task attempted: inspect workspace for an existing repository, determine
  new vs existing project, check runtimes, research competitor/licence
  landscape, produce Phase 0 documents and an implementation plan.
- Initial plan: read-only inspection first; create project folder only
  after confirming no existing repo; write the six Phase 0 documents plus
  competitor analysis; stop before implementation for owner approval.
- Files inspected: workspace top-level listing, `repos/` and `tools/`
  listings, search for `.git` within two levels (none found). No existing
  project files were opened or modified.
- Commands executed: directory listings; runtime version checks
  (Python 3.12.3, Node v24.22.1, npm 10.9.4, git 2.43.0, sqlite3 3.45.1;
  Go/Rust/Java/Docker not found); disk check (142 GB free).
- Research: web searches on DefectDojo, Faraday, Vigilo, ZAP, Nuclei,
  reconFTW licences/capabilities. One conflict found (Nuclei MIT vs an
  AGPL claim in a third-party file) — recorded as unverified, not resolved
  by assertion.
- Files changed: created `open-security-evidence-platform/` with
  PROJECT_STATUS.md, ARCHITECTURE.md, ROADMAP.md, THREAT_MODEL.md,
  DECISIONS.md, AGENT_EVALUATION.md, docs/COMPETITOR_ANALYSIS.md.
  No code written, no dependencies installed, no Git operations.
- Tests passed/failed: none — Phase 0 has no code. No test results claimed.
- Bugs introduced/fixed: none known.
- Incorrect assumptions: initially expected a repository might exist;
  inspection showed a new project. Corrected before creating anything.
- Human interventions required: owner decisions pending — final name/
  copyright holder, stack approval (D-003), licence target (D-002),
  Phase 1 approval.
- Limitations: competitor capabilities are from public docs/search results,
  not hands-on use; marked verified vs assumption in the analysis.
  Docker absence limits isolation design (recorded, not worked around
  silently).
- Final verified outcome: Phase 0 documents exist as listed; workspace
  facts above were directly observed. Implementation has not begun.

## 2026-12-30 — V1 autonomous implementation

- Task attempted: full V1 per owner master directive — foundation, Engine A,
  policy/broker, Engine B, AI gateway, web UI, CLI, tests, hardening,
  docs/release readiness. No commit/push/publish/external targets.
- Plan: modular monolith in src/osep/, pinned dependencies in a project
  venv, tests alongside each layer, local vulnerable/clean test apps,
  independent security-review and documentation subagents.
- Commands executed: venv creation; pip install of pinned deps; pytest
  runs; pip-audit; fresh-venv install + migration + suite; CLI smoke
  against a local vulnerable app; real `osep serve` loopback HTTP smoke;
  grep checks for subprocess/shell/eval paths (none in src).
- Tests: first full run 26 passed / 6 failed — httpx picked up ambient
  proxy environment variables and crashed parsing them. Fixed properly by
  setting trust_env=False on broker/AI clients (ambient proxies must not
  redirect security-testing traffic). Final: 32 passed.
- Bugs found and fixed: proxy-env crash (above); asset URLs could retain
  secret query parameters — now redacted on storage; initial dependency
  pins had 15 known vulnerabilities per pip-audit — upgraded and
  re-pinned, re-audit clean.
- Incorrect assumptions: initial dependency versions chosen from memory
  were stale/vulnerable; corrected via pip-audit rather than assertion.
- Limitations: DNS not IP-pinned (documented residual rebinding window);
  no UI authentication (loopback only); scanner execution disabled
  (import-only); cloud AI not exercised against a real provider;
  no screenshots captured; concurrency semaphore exists but engine runs
  sequentially in V1.
- Human interventions: none during build; final name/copyright holder and
  any publication remain owner decisions.
- Final verified outcome: see docs/ACCEPTANCE.md for condition-by-condition
  evidence. V1 is complete within its documented scope; items marked
  Not verified / Not in V1 there are not claimed.
- Independent security review (subagent, read-only, probe-confirmed):
  found CSRF cookie fixation, scope-immutability bypass via
  execute/retest, unbound/reusable approvals with redirect escape,
  encoded-path scope escape, CGNAT treated as public, per-instance
  budget reset, import resource-exhaustion/500s, redaction gaps, and
  dedupe poisoning of engine confirmations. Fixes implemented with
  regression tests: HMAC-signed CSRF tokens + exact Origin match,
  execution-started marking in the broker, single-use approvals bound
  to operation/check/URL, approval not carried across redirects,
  encoded-segment rejection, `not ip.is_global` private check,
  persistent cumulative request budget, import caps before parse +
  parser type guards + body-size limit, stronger redaction, engine
  findings in a separate dedupe namespace, non-loopback bind refusal,
  idempotent planning. Suite grew 32 -> 38 tests, all passing.
  Residual documented limitations: DNS not IP-pinned, no UI auth
  (loopback only), evidence not encrypted at rest.

## 2026-12-30 — Baseline lock and V1.1 plan

- Owner declared V1 the approved engineering baseline; rules recorded in
  docs/V1_1_PLAN.md (preserve compatibility, never weaken tests, no
  security claim without reproducible evidence, no external targets or
  publish/push/commit without approval, no cosmetic rewrite).
- Baseline verified before planning: `.venv/bin/python -m pytest -q`
  -> 38 passed, 3 warnings, 8.68s. Source export hash recorded in plan.
- Produced docs/V1_1_PLAN.md only. No code changed, no tests changed.
- Plan prioritises documented V1 limitations (DNS rebinding window, no UI
  auth, unproven migration/backup path, example-only importer robustness)
  over new capability; scanner execution remains deferred on isolation.

## 2026-12-30 — V1.1 P0.3 Migration and data-safety proof

- Baseline before change: 38 passed, 3 warnings. After: 45 passed,
  5 warnings (`.venv/bin/python -m pytest -q`). No existing test removed
  or weakened; 7 tests added in tests/test_data_safety.py.
- Implemented src/osep/backup.py (SQLite backup-API snapshot, evidence
  copy, SHA-256 manifest; restore verifies checksums + entry-name safety
  + SQLite integrity_check before writing; overwrite refused without
  --force; CSRF secret excluded) and CLI backup/restore/verify-integrity.
- Evidence: upgrade harness (Alembic V1 schema + seed + upgrade head, data
  intact), backup/restore rehearsal test + real CLI rehearsal transcript
  (backup sha256 7c70c4fc..., 2 entries, verify-integrity ok), tampered
  backup refused with nothing written, traversal entry refused, corrupt
  and missing artefacts detected.
- Bugs found during work: first seed used manual evidence only, which
  stores no artefact file (backup had DB entry only) — test seed fixed to
  import a report; tamper fixture flipped trailing zero padding and did
  not change the hash — fixture fixed to flip a mid-file byte. Both were
  test-fixture defects, recorded rather than hidden.
- Limitations: only migration 0001 exists, so upgrade proof is
  head-idempotence + harness, not a cross-version upgrade; backup is not
  encrypted; restore --force overwrites DB/evidence in place (no atomic
  swap); integrity check reports unreferenced artefacts without failing.

## 2026-12-30 — V1.1 P0.1 DNS rebinding design spike

- Spike only: no production code modified; suite 45 passed before/after.
- Code-read sequence: policy resolves via getaddrinfo and discards the
  validated IPs; broker hands hostname URL to httpx, which re-resolves.
- Local fixtures (loopback, local CA, SAN-only cert): current-path
  rebinding reproduced (policy saw 93.184.216.34, connection went to
  127.0.0.1); IP-pinned prototype (URL host rewrite + Host header +
  sni_hostname extension) passed 10/10 incl. IPv6, SNI/Host observation,
  hostname-mismatch and no-SNI fail-closed, redirect block/follow.
- Pool check: two pinned requests on one client produced two TLS
  handshakes (no silent reuse) on httpx 0.29.0/httpcore 1.0.9.
- Recommendation recorded in docs/P0_1_DNS_SPIKE.md: implement IP-pinned
  transport with per-hop re-pinning; re-resolution mitigation rejected
  as window-narrowing only. DNS rebinding is NOT fixed; awaiting owner
  approval for production implementation.
