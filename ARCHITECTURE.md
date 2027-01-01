# Architecture — Open Security Evidence Platform (working name)

Status: V1 implemented 2026-12-30 as designed, with one change: external
tools are import-only in V1 (no subprocess execution; see DECISIONS D-009).
Module layout is flat under src/osep/ (config, models, services, scope,
policy, broker, ingest, assess, ai, reports, web, cli, evidence_store,
audit, security, db) rather than subpackages.

## Shape

Modular monolith, local-first. One Python application serving a local web UI
and a CLI over the same service layer; SQLite database; evidence artefacts in
a separate content-addressed file store; external tools only through isolated
adapters behind a policy controller and execution broker; optional
provider-independent AI gateway. No microservices, no required cloud account,
no required AI provider.

Proposed stack (rationale and licence status in DECISIONS.md D-003; every
dependency licence must be verified before it is added):

- Python 3.12, FastAPI (HTTP API + server-rendered UI), Jinja2 templates,
  minimal vanilla JS (no SPA build chain in v1).
- SQLite via SQLAlchemy + Alembic migrations.
- httpx for bounded outbound HTTP from the execution broker only.
- pytest for tests; standard-library argparse for the CLI initially.
- Pydantic for boundary validation of untrusted imports and AI output.

## Modules (planned boundaries)

- `core/` — domain entities and invariants. No I/O, no framework imports.
- `policy/` — deterministic policy controller. Decides Allowed / Approval
  required / Denied for every planned operation. AI output is an input to
  requests, never to policy.
- `scope/` — target parsing and validation: scheme, host, port, path,
  DNS resolution pinning, redirect re-validation, private/loopback rules.
- `evidence/` — artefact store (content hash addressed), provenance records,
  redaction, report rendering from stored evidence only.
- `ingest/` — report parsers (JSON, JSONL, SARIF, CSV) and tool adapters
  (ZAP, Nuclei later). Parsers treat input as hostile: size/depth limits,
  schema validation, no code execution, no instruction following.
- `assess/` — Engine B planning: discovery, hypothesis lifecycle, check
  catalogue of approved low-risk operations, coverage accounting.
- `ai/` — provider gateway: local providers first, cloud only on explicit
  per-assessment opt-in with redaction and a visible provider indicator.
  Structured outputs validated against schemas; failures degrade to
  deterministic mode.
- `audit/` — append-only audit events for security-relevant actions.
- `web/` and `cli/` — thin interfaces over the same services.

## Domain model (shared evidence core)

Entities: Assessment, Scope, Asset, Observation, Hypothesis, Finding,
Evidence, Verification, Provenance, Approval, AuditEvent.

Rules that the model must enforce in code, not just in UI text:

- Observation (something seen), Hypothesis (something suspected), and
  Finding (something assessed) are distinct records with explicit links.
- Severity and confidence are separate fields; neither derives from the
  other automatically.
- Finding state is one of Confirmed, Probable, Suspected, Rejected,
  Unverified. Imported claims start Unverified. Confirmed requires a
  Verification record with evidence produced or checked by this platform
  under an authorised scope, or explicit human confirmation recorded as an
  Approval.
- Every Finding traces to Observations/Evidence with Provenance (source
  tool, version, import hash, timestamps, operator or engine).
- Scope is immutable once execution starts; changes are amendments that
  require approval and are audit-logged; prior results keep the scope
  version they ran under.
- Coverage is a first-class output: tested, skipped, blocked, and untested
  areas are listed. Reports must not imply untested means secure.
- Secrets are stored only as redacted references in evidence; raw secrets
  never enter logs, reports, or AI prompts.

## Execution path (Engine B and verification checks)

1. Planner (human or AI-assisted) proposes an operation from the approved
   catalogue with target, parameters, and budget.
2. Policy controller evaluates authorisation, scope, operation class,
   budgets (requests, concurrency, time), and approval profile.
   Decision: Allowed, Approval required, or Denied. Denied cannot execute;
   there is no override path in code.
3. Execution broker runs allowed operations with timeouts, redirect
   re-validation on every hop, response size caps, and full audit logging.
   External tools run as subprocesses with argument arrays (never shell
   strings), scrubbed environment, working-directory jail, and resource
   limits; see THREAT_MODEL.md for isolation limits without Docker.
4. Results become Observations + Evidence. Verification compares evidence
   against the hypothesis/finding claim and records Confirmed / Rejected /
   Inconclusive with reasons. Failed verification never creates a
   Confirmed finding.

## AI boundaries

- AI may summarise, correlate, propose hypotheses, and draft remediation
  text. AI may not grant permissions, alter scope or policy, execute
  operations, or mark findings Confirmed.
- Local-first: default provider is local or none. Cloud requires explicit
  opt-in per assessment, shows the provider, sends redacted/minimised data,
  and logs what was sent (hashes, not raw secrets).
- All model output is untrusted input: schema-validated, size-limited, and
  never executed as instructions or code.

## Data and deployment

- Single local process; binds to loopback by default; no telemetry.
- SQLite file + evidence directory under a configurable data dir; export is
  a self-contained report bundle (HTML + JSON) rendered from stored records.
- Backups are file copies; migrations are versioned and tested.
