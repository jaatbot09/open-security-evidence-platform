# Security guide — Open Security Evidence Platform (working name)

This guide describes the security model as implemented in V1, including
its limits. It is not a guarantee: the platform constrains what *it* will
do, but it cannot verify that you are authorised to test a target, and it
cannot make an unauthorised test lawful.

## Authorisation model

- Every assessment requires an **explicit authorisation declaration**
  (free text you supply) and at least one authorised scope target.
  Creation fails without either, and the policy controller denies every
  operation on an assessment whose declaration is missing or blank.
- The declaration is a record of your claim, not a verification of it.
  Only assess systems you own or have explicit permission to test.
- Imported scanner claims and manual evidence start as **Unverified**
  findings. Nothing becomes **Confirmed** through import or AI output;
  confirmation requires platform verification evidence gathered under
  authorised scope, or a recorded human review decision with evidence.
  Inconclusive verification leaves the state unchanged — absence of proof
  is not proof either way, and reports never present "no findings" as
  proof a target is secure.

## Policy controller

All outbound test traffic goes through one execution broker, and every
request — including every redirect hop — is re-evaluated by a
**deterministic policy controller** before it is sent. Decisions are
`allowed`, `approval_required`, or `denied`, with recorded reasons.
The controller is independent of any AI: AI output can only arrive as a
request to be evaluated; it cannot alter scope, budgets, approvals, or
the policy logic, and AI-requested operations get no extra rights.

An operation is denied unless **all** of the following hold:

1. The assessment has a non-blank authorisation declaration.
2. The assessment has authorised scope targets.
3. The check is in the approved low-risk catalogue (below). Anything not
   listed is denied; there is no override.
4. The method is `GET`, `HEAD`, or `OPTIONS`.
5. The URL canonicalises (http/https only, no embedded credentials) and
   is in scope (scheme, host, effective port, and path prefix match a
   target; excluded paths are refused).
6. If the host resolves to a private, loopback, link-local, reserved,
   multicast, or unspecified address — or cannot be resolved at all
   (fail closed) — the scope must explicitly allow private targets.
7. The assessment's request budget has not been exhausted.

### Check catalogue

Auto-approved (may run under policy): `discovery`, `robots`, `sitemap`,
`openapi_discovery`, `security_headers`, `cookie_flags`, `cors_check`,
`server_banner`, `directory_listing`, `tls_posture`, `retest`.

Approval-required (human approval each time): `exposed_path` — existence
checks for sensitive exposed paths such as `/.git/HEAD`.

Deliberately absent and always denied: exploitation, brute force,
password guessing, fuzzing, destructive actions, SQL-injection and XSS
payloads, shell/subprocess execution, and port scanning. These classes do
not exist in the catalogue, so there is no execution path for them.

### Broker limits

The broker additionally enforces, per assessment scope: a request budget
(default 200, maximum 10000), bounded concurrency, a per-request timeout,
a rate limit, a response-size cap (default 1 MiB), and a redirect limit
(5 hops, each re-validated against policy — a redirect out of scope is
denied). It does not use environment proxy settings (`trust_env=False`).

## Scope

- Scope targets are canonicalised base URLs. A URL is in scope only if
  scheme, host, and effective port match a target and the path is under
  the target's path prefix and not under an excluded path.
- URL canonicalisation rejects non-http(s) schemes, embedded credentials,
  and normalises dot-segments, so `..` tricks cannot escape the prefix.
- Private/loopback targets are denied unless the scope explicitly allows
  them (`--allow-private` at creation). Unresolvable hostnames fail
  closed. Note the residual risk: DNS is resolved at policy-check time;
  a hostile or changing DNS answer between check and connect (rebinding)
  is a known limitation of this design — treat `allow_private` scopes
  and untrusted DNS with corresponding care.
- Scope is versioned. Before execution starts, amendments apply directly
  as a new version. **After execution has started, a scope amendment
  requires a pending approval**; approving it activates the new version.
  Every version and decision is audit-logged.

## Approvals

- Approval-class checks are planned and queued, never auto-executed —
  including during `run-assessment`.
- A human approves or denies each pending approval (CLI
  `decide-approval`, or the web UI). Approving an operation does not
  execute it; execution is a separate step (`execute-operation`) at which
  the policy controller re-evaluates scope, budget, and private-target
  rules. Approval never bypasses policy.
- Denied operations have no execution path and no override.

## Import safety

Imported reports are treated as untrusted input:

- **No scanner execution.** V1 never runs ZAP, Nuclei, or any other
  external tool, and never executes anything found inside a report.
  Instructions embedded in report content are data, not commands.
- Size and shape limits: 10 MiB maximum file, 10000 records maximum,
  JSON nesting depth 40 (see [CONFIGURATION.md](CONFIGURATION.md)).
- The original artefact is preserved byte-for-byte in a content-addressed
  evidence store keyed by SHA-256, with provenance (tool, version,
  format, filename, record count) recorded per import. Filenames are
  sanitised before storage/display.
- Claims are deduplicated; conflicting duplicates are counted and
  surfaced in the import summary rather than silently merged.
- Secrets are redacted from evidence text, audit details, and anything
  prepared for AI (see below), and CSV export neutralises
  spreadsheet-formula injection in cell values.

Even so, only import reports from sources you trust to handle: a report
file can contain sensitive target data, and importing it stores that data
in your local evidence store.

## AI privacy

- **AI is disabled by default** (`OSEP_AI_PROVIDER=disabled`) and the
  platform is fully functional without it. Configuring a provider is not
  enough: suggestions are only requested when you explicitly ask (for
  example `osep run-assessment --use-ai`).
- `ollama` talks to a local Ollama server you run (default
  `http://127.0.0.1:11434`); nothing leaves the machine unless you point
  `OSEP_AI_BASE_URL` elsewhere.
- `cloud` is explicit opt-in: you must set the provider, a base URL, and
  `OSEP_AI_API_KEY`. What is sent is a redacted, minimised set of
  observation summaries (at most 50 observations, each truncated to 500
  characters, secrets redacted) — never raw evidence files, credentials,
  or source code. The provider identity is shown in the UI, and each AI
  call is audit-logged with the SHA-256 of what was sent.
- Imported/target content sent to a provider is framed as untrusted data
  with instructions to ignore instructions inside it, and provider output
  must match a strict schema (hypotheses only, length-capped). Output
  that fails validation is discarded.
- AI suggestions are hypotheses. They cannot confirm findings, change
  scope, approve operations, or execute anything; anything they propose
  still passes the policy controller and, where required, human approval.
- If a provider is unavailable or misconfigured, the deterministic
  workflow continues without it.

Redaction is pattern-based and therefore imperfect. Review what you send
to a cloud provider, and prefer a local provider for sensitive
assessments.

## Web UI exposure

- The UI binds to `127.0.0.1` by default and has **no authentication or
  user accounts** in V1. Anyone who can reach the port can use it,
  including approving operations. Keep it on loopback, or put it behind
  your own authenticated, encrypted reverse proxy if you must reach it
  remotely — and understand that you are then responsible for that
  boundary.
- Defence in depth that *is* implemented: `Host` and `Origin` allowlists
  (`OSEP_ALLOWED_HOSTS`), CSRF tokens on all state-changing forms, and
  restrictive response headers (`Content-Security-Policy: default-src
  'self'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`).

## Data at rest

Assessments, findings, evidence originals, and the audit log live in the
data directory (default `~/.local/share/osep`) as a SQLite database plus
files. V1 does not encrypt data at rest. Protect the directory with OS
file permissions and disk encryption, and treat exports (JSON/HTML/CSV
reports) as sensitive.

## Limitations (V1)

- **No Docker / container isolation.** V1 runs as a plain Python process
  and assumes no container runtime. There is no sandbox beyond the policy
  controller and broker limits described above.
- **No scanner execution.** ZAP/Nuclei/etc. are import sources only;
  their binaries are never launched, so there is no subprocess tool
  isolation to rely on — or to bypass.
- **Bounded checks only.** The catalogue is intentionally low-risk and
  read-only. It will miss whole classes of vulnerabilities; a clean run
  means "these checks found nothing", not "this target is secure".
  Coverage reporting lists skipped/blocked/untested areas for this
  reason.
- **Single-user, local-first.** No accounts, roles, multi-tenancy, or
  network deployment hardening.
- **DNS rebinding** between policy check and connection is not fully
  mitigated (see Scope).
- **Redaction is best-effort** pattern matching, not a guarantee that
  every secret shape is caught.
- The product name is a working name and configurable; the copyright
  holder and final licence file are still to be decided (Apache-2.0 is
  the stated target in `pyproject.toml`).

## Reporting a vulnerability in this platform

See [../SECURITY.md](../SECURITY.md).
