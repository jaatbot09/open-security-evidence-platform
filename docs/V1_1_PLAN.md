# V1.1 Plan — Engineering Baseline Lock

Status: **plan only, no implementation started.** Prepared 2026-12-30.
Baseline: V1 as exported in `open-security-evidence-platform-source.zip`
(SHA-256 `c2abc93a67e7c2dc1878a825e5ddab1c161e3f301428e188613b2c946a5e95a9`),
test suite 38 passed (re-run at plan time: 38 passed, 3 warnings, 8.68s).

## Baseline rules (binding for all V1.1 work)

1. Existing functionality and backward compatibility are preserved:
   database schema changes only via additive Alembic migrations with an
   upgrade test from a V1 database; CLI commands and report formats keep
   working; config keys are added, not renamed, without a deprecation note.
2. Tests are never removed or weakened to make a build pass. A test may be
   changed only when the behaviour it asserts is intentionally changed,
   with the reason recorded in AGENT_EVALUATION.md.
3. No security fix is claimed without reproducible evidence: a failing
   test/probe before, passing after, both recorded.
4. No external targets, no publish/push/commit without explicit owner
   approval. Local loopback test apps only.
5. No rewrite for sophistication. Every change must cite the limitation,
   risk, or measured problem it addresses.
6. Each change updates PROJECT_STATUS.md, AGENT_EVALUATION.md, and
   CHANGELOG.md with tests executed and actual results.

## Prioritised work

### P0 — Correctness and security gaps already documented in V1

**1. DNS rebinding window (THREAT_MODEL residual).**
Problem: DNS is validated at policy time but the connection re-resolves,
leaving a rebinding window between check and connect.
Plan: design spike first — custom httpx transport that connects to the
validated IP while preserving Host/SNI and certificate verification for
HTTPS. If correct TLS behaviour cannot be proven with local tests
(self-signed + hostname-mismatch fixtures), the fallback is fail-closed:
re-resolve immediately before connect and abort if the answer set changed,
documented as mitigation, not elimination. Never claim "fixed" beyond what
tests prove.
Evidence required: rebinding fixture (resolver answer flips between policy
check and connect) blocked; HTTPS to local TLS fixture still verifies;
existing 38 tests stay green.

**2. Authentication before any non-loopback use.**
Problem: UI has no user auth; safety rests entirely on loopback bind.
Plan: single-operator local auth (password hash in config/data dir, signed
session cookie, login rate limit) required automatically when bind is
non-loopback; loopback default unchanged. No multi-user/SSO scope creep.
Evidence: unauthenticated non-loopback request rejected in tests; CSRF
suite still passes; session fixation probe.

**3. Migration and data-safety proof.**
Problem: only migration 0001 exists; upgrade/backup path unproven.
Plan: V1-database fixture → upgrade → data intact test; documented
backup/restore rehearsal (DB + evidence dir) executed and recorded;
evidence-store integrity check command (hash verification walk).
Evidence: rehearsal transcript in AGENT_EVALUATION.md; corrupted-artefact
fixture detected by integrity check.

**4. Importer robustness depth.**
Problem: hostile-input limits exist but are example-tested, not fuzzed.
Plan: property/fuzz-style tests for JSON/JSONL/SARIF/CSV parsers (random
mutations of fixtures, bounded runtime), asserting no crash-500, no limit
bypass, errors stay understandable. Fix only what fuzzing actually finds.
Evidence: fuzz corpus results recorded; any fix ships with regression test.

### P1 — Capability, only after P0

**5. SARIF export** (interop with existing tooling; import already exists).
Additive, format-tested against the SARIF schema shape used by importer
fixtures; round-trip test import→export→import preserves states, and
exported Unverified never becomes Confirmed downstream by our own importer.

**6. Authenticated assessment sessions** (test-account cookie/header
profiles stored as secret references, injected by broker only, redacted
everywhere). Justified by grey-box realism; high secret-handling risk, so
it waits for P0 auth/redaction proof. Approval-required by default.

**7. OpenAPI-driven surface discovery depth** (parse spec already fetched
in discovery; enumerate operations as assets/coverage items; still only
approved low-risk checks). No parameter fuzzing.

**8. Dependency maintenance cadence**: scheduled pip-audit re-check and
pin updates with full-suite gate; recorded in CHANGELOG. (V1 already
proved this matters: 15 known vulns in first pins.)

### Explicitly deferred / non-goals for V1.1

- External scanner execution (ZAP/Nuclei binaries): still blocked on real
  isolation (no Docker here). Revisit only with an isolation design the
  owner approves; import adapters remain the supported path.
- Real cloud AI verification: needs owner credentials/approval; mock-
  transport failure tests remain the evidence level until then.
- Microservices, SPA rewrite, multi-tenancy, exploit/destructive checks,
  password guessing, uncontrolled fuzzing: out of scope, unchanged.
- Final product name/copyright holder: owner decision, blocks publication,
  not engineering.

## Sequencing and exit criteria

Order: 3 (data safety, cheap) → 1 (spike, then implement or mitigate) →
2 → 4 → 5 → 8 → 6 → 7. Each item is its own change with tests first
where a defect is claimed. V1.1 is done when P0 items have recorded
evidence (or a documented, owner-accepted residual), the full suite is
green with no test removed/weakened, docs match behaviour, and
ACCEPTANCE.md is updated with the new evidence level per claim.

## Risks

- IP-pinned HTTPS is easy to get subtly wrong (SNI, cert hostname, IPv6,
  redirects); the spike may conclude mitigation-only. That outcome is
  acceptable if documented honestly.
- Auth adds session/CSRF surface; keep it single-operator and boring.
- Fuzzing may surface parser bugs whose fixes change error messages;
  acceptable, recorded, not silent.
