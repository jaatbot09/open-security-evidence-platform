# Changelog

All notable changes to this project are recorded here. The product name
("Open Security Evidence Platform") is a working name and configurable;
the final name and copyright holder are still to be decided.

## [1.0.0] — 2026-12-30

First release (V1). Local-first, single-user, Python 3.12+.

### Added

- **Assessments with authorisation and scope.** Creating an assessment
  requires an explicit authorisation declaration and at least one
  authorised target; scope is versioned, supports excluded paths,
  private-target opt-in, and a request budget. Scope amendments after
  execution starts require human approval.
- **Evidence import (Engine A).** Import generic JSON, JSONL, SARIF, CSV,
  ZAP JSON, and Nuclei JSONL reports, with format auto-detection, size/
  record/nesting limits, deduplication with conflict reporting, original
  artefacts preserved by SHA-256 in a content-addressed evidence store,
  and full provenance per import. Imported claims and manual evidence
  start **Unverified**; confirmation requires verification evidence or
  recorded human review.
- **Bounded assessment (Engine B).** A deterministic, AI-independent
  policy controller gates every request (authorisation, scope, check
  class, method, private-target rule, budget), including each redirect
  hop. Low-risk read-only check catalogue (discovery, robots, sitemap,
  OpenAPI discovery, security headers, cookie flags, CORS, server banner,
  directory listing, TLS posture, retest); the exposed-sensitive-path
  check requires per-operation human approval. Exploitation, brute force,
  fuzzing, payload injection, shell/subprocess, and port-scan classes do
  not exist and are always denied. Coverage reporting lists
  skipped/blocked/untested areas; absence of findings is never presented
  as proof of security.
- **Approvals workflow.** Pending approvals for approval-class operations
  and post-execution scope amendments, decidable via CLI or web UI;
  execution re-checks policy at run time.
- **Optional AI hypotheses.** Disabled by default. Local Ollama or an
  explicitly configured cloud provider can suggest investigation
  hypotheses from redacted, minimised observation summaries; output is
  schema-validated and cannot confirm findings, change scope, or execute
  anything. AI calls are audit-logged with a hash of what was sent.
- **Web UI.** Server-rendered UI on loopback by default
  (`127.0.0.1:8765`): dashboard, assessments, findings, approvals,
  settings, and report downloads. Host/Origin allowlists, CSRF tokens,
  and restrictive security headers included.
- **CLI.** `osep` command covering database setup/migration, assessment
  creation, import, manual evidence, planning, running, approvals,
  operation execution, retest, report export (JSON/HTML/CSV), and
  serving the web UI. See [docs/CLI.md](docs/CLI.md).
- **Reports.** JSON, HTML, and CSV exports distinguishing confirmed,
  unverified, and rejected findings, with provenance and coverage.
- **Audit log.** Policy decisions, broker requests, imports, approvals,
  verification, and AI activity are recorded.
- **Documentation.** Install, configuration, CLI, and security guides,
  plus contributing, code-of-conduct, and security-policy documents.
  Demo import fixtures in `examples/`.

### Known limitations

- **No external scanner execution.** ZAP/Nuclei/etc. are import sources
  only; binaries are never launched. No Docker or container isolation is
  used or assumed.
- **No authentication.** The web UI is single-user and loopback-oriented;
  anyone who can reach the port can use it.
- **Bounded checks only.** The low-risk catalogue will miss whole classes
  of vulnerabilities; a clean run is not proof a target is secure.
- **No encryption at rest** for the SQLite database or evidence store.
- DNS rebinding between policy check and connection is not fully
  mitigated; secret redaction is best-effort pattern matching.
- Final product name, copyright holder, and licence file are still to be
  decided (Apache-2.0 is the target declared in `pyproject.toml`).

## Unreleased (V1.1)

- P0.3 Migration and data-safety proof: `backup`/`restore`/
  `verify-integrity` CLI commands with checksum-verified restore,
  overwrite/traversal refusal, V1-schema upgrade harness test, and
  backup/restore rehearsal tests (suite 38 -> 45 tests).
