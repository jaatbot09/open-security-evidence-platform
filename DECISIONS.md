# Decisions Log — Open Security Evidence Platform (working name)

Format: decision, status, reasoning, consequences. Proposed decisions need
owner approval where marked.

## D-001 Product name configurable — Accepted (from brief)

Working name "Open Security Evidence Platform"; final name not selected.
Name/branding live in configuration, never hard-coded into domain logic,
schemas, or artefact formats.

## D-002 Licence target Apache-2.0, not finalised — Proposed

Target Apache-2.0 subject to compatibility review. No LICENSE file is added
and no legal compliance is claimed until: existing licences (none — new
project), every dependency licence, and every integrated tool's licence are
recorded. Known landscape from Phase 0 research (verify again at integration
time): DefectDojo BSD-3-Clause, Faraday GPL-3.0, Vigilo (CERT-EU) EUPL-1.2,
ZAP Apache-2.0, Nuclei engine+templates MIT (official sources; an earlier
third-party AGPL claim was not corroborated), reconFTW framework MIT
(component tools carry their own licences). Proposed stack licences verified
from primary repos 2026-12-30: FastAPI/Pydantic/SQLAlchemy/Alembic/pytest
MIT, Jinja2/httpx BSD-3-Clause; SARIF is an OASIS standard (RF on RAND
terms), not a software licence — implementing against the spec differs from
copying spec text/schemas or adopting a SARIF library. Copyleft tools are
integrated only as external processes/report sources, never copied code,
without explicit legal review.

## D-003 Stack: Python modular monolith — Proposed

Python 3.12 + FastAPI + Jinja2 server-rendered UI + SQLite/SQLAlchemy/
Alembic + httpx + pytest; argparse CLI first. Reasoning: available runtime
on the build machine (Python 3.12.3 verified; Go/Rust/Java/Docker absent),
strong parsing/security ecosystem, single-process local deployment, mature
testing. Alternatives considered: TypeScript/Node (viable; native SQLite
bindings and SPA build chain add moving parts for v1), Django (heavier than
needed; DefectDojo already occupies that shape). Every dependency licence
must be verified and pinned before first import; stdlib is preferred where
it is genuinely sufficient.

## D-004 No Docker assumption — Accepted (environment fact)

Docker is not available in the current build environment. v1 must install
and run without it. Tool isolation uses subprocess controls (argv-only,
scrubbed env, cwd jail, limits) with documented weaker guarantees; optional
container isolation can be added later where available.

## D-005 Policy controller is deterministic and AI-independent — Accepted

Allowed / Approval required / Denied decisions come from deterministic code
over authorisation, scope, operation class, and budgets. AI proposes; it
never permits. Denied operations have no execution path or override.

## D-006 Imported claims start Unverified — Accepted

No importer, adapter, or AI output can create a Confirmed finding.
Confirmation requires platform verification evidence under authorised scope
or recorded human approval.

## D-007 Phase-gated delivery — Accepted

Phases 0–5 as in ROADMAP.md; each phase reports executed tests and actual
results and stops for owner approval. No commits/pushes/publication without
owner approval. No external targets in development or tests; local test
apps with known ground truth only.

## D-008 AI optional and local-first — Accepted

Platform is fully functional with AI disabled. Cloud providers require
explicit per-assessment opt-in, visible provider identity, redaction/
minimisation, and send-logging. Raw evidence/credentials/source are never
silently transmitted.

## D-009 External scanner execution disabled in V1 — Accepted (owner directive)

ZAP/Nuclei binaries are not installed and Docker isolation is unavailable,
so V1 ships report-import adapters only (ZAP JSON, Nuclei JSONL), tested
with fixtures. No subprocess execution path exists in the codebase.
Execution adapters require a future isolation design and owner approval.

## D-010 Dependency pins updated after pip-audit — Accepted

Initial pins had 15 known vulnerabilities (jinja2, pytest,
python-multipart, starlette via fastapi). Direct dependencies were upgraded
to current fixed versions and re-pinned in pyproject.toml; pip-audit then
reported no known vulnerabilities. See docs/LICENCE_AUDIT.md.
