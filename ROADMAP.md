# Roadmap — Open Security Evidence Platform (working name)

Each phase ends with a report (implemented, files changed, tests executed,
actual results, limitations, security concerns, next prerequisites) and
needs owner approval before the next phase starts. No phase is skipped to
make the product look complete.

## Phase 0 — Audit and plan (current)

- Workspace/repository audit, stack proposal, architecture, threat model,
  decisions log, competitor analysis, evaluation log.
- Exit: owner approves plan and Phase 1 scope.

## Phase 1 — Foundation

- Project skeleton, configuration (product name configurable), SQLite +
  migrations, core domain models with invariant tests, assessment + scope
  model (immutable-after-start, amendment flow), evidence store abstraction
  (content-addressed), audit event model, licence audit of every dependency
  before it is added, initial unit/integration/persistence tests.
- No scanning, no adapters, no AI calls.
- Exit: tests green and recorded; scope/immutability invariants proven by
  tests that fail when the invariant is broken (mutation spot-checks).

## Phase 2 — Engine A (evidence integration)

- Importers: generic JSON, JSONL, SARIF, CSV with hostile-input limits;
  original artefact preservation with hashes; normalisation into
  Observation/Finding(Unverified); deduplication and correlation with
  conflict tracking; manual evidence entry; technical report export.
- First direct adapter only if it can run isolated and be exercised against
  a local test target (ZAP report import before ZAP execution).
- Exit: import tests incl. malicious fixtures (oversized, deeply nested,
  instruction-laden, secret-bearing) pass; imported claims never auto-confirm.

## Phase 3 — Policy-controlled execution

- Policy controller (Allowed / Approval / Denied), execution broker, scope
  validation incl. DNS/redirect handling, request/concurrency/time budgets,
  approval workflow, subprocess isolation for adapters, audit completeness.
- Security test suite: out-of-scope rejection, redirect escape, budget
  enforcement, denied-operation non-execution, AI-cannot-modify-policy,
  secret non-exposure in logs/reports.
- Exit: every control has a failing-when-broken test; local vulnerable and
  clean test apps with known ground truth wired in.

## Phase 4 — Engine B (bounded autonomous assessment)

- Assessment planning from approved low-risk check catalogue, web/API
  surface discovery within scope, observation analysis, hypothesis
  generation (deterministic first; AI-assisted optional), verification and
  coverage reporting (tested/skipped/blocked/untested).
- Nuclei adapter restricted to reviewed low-impact templates, if licence
  and isolation review pass. reconFTW only after core workflow is stable.
- Exit: end-to-end run against local test apps only; ground-truth scoring
  recorded; no external target ever used in tests.

## Phase 5 — Hardening and productisation

- UI polish for maintainer workflow, retesting flow, installation/local
  deployment docs, governance files (LICENSE after audit, README,
  CONTRIBUTING, SECURITY, CODE_OF_CONDUCT, CHANGELOG), performance and
  reliability checks, responsible-disclosure guidance.
- Exit: fresh-machine install rehearsal, documentation checks, dependency
  and licence check in CI-equivalent local script.

## Deferred (explicit non-goals for v1)

Deep business-logic testing, destructive testing/exploitation, general
network infrastructure assessment, advanced source-code analysis, automatic
patch generation, enterprise multi-tenancy, large-scale cloud scanning,
agent marketplaces. Expanding scope requires a documented decision.
