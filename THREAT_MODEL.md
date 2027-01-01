# Threat Model — Open Security Evidence Platform (working name)

Status: V1 implemented 2026-12-30. Controls below are implemented and
tested except where marked limitation. External tools are NOT executed in
V1 (report import only, no subprocess path). Known residual limitations:
DNS is validated at policy time but connections are not IP-pinned, so a
fast-flipping DNS record could theoretically rebind between check and
connect (mitigated by scope host allowlist + private-address denial at
check time; full pinning deferred); the local UI has no user
authentication and relies on loopback binding + Host/Origin/CSRF checks;
evidence is not encrypted at rest.

## Assets

- Assessment data: scope/authorisation records, findings, evidence
  artefacts, reports (may contain sensitive target details).
- Credentials/tokens a user supplies for authorised testing.
- The host machine and local network the platform runs on.
- Integrity of conclusions: a false Confirmed or a false "secure" is a
  security failure, not just a bug.
- Audit trail completeness.

## Trust boundaries

1. Imported reports/files — fully untrusted. May contain malicious payloads,
   embedded instructions for AI, secrets, decompression bombs, path
   traversal names, and false claims.
2. Target web apps/APIs — untrusted responses, redirects, headers, bodies;
   may attempt SSRF-style redirection, oversized/slow responses, content
   that attacks parsers or the UI (stored XSS via evidence display).
3. External tools (ZAP, Nuclei, later reconFTW) — semi-trusted code running
   with our privileges unless isolated; their output is untrusted.
4. AI providers — model output untrusted; cloud providers are external
   recipients of potentially sensitive data.
5. Local user — authorised operator; still protected from accidents by
   scope immutability, budgets, approvals, and audit.

## Threats and required controls

- **Scope escape (SSRF by design flaw):** DNS rebinding, redirect to
  out-of-scope/private addresses, URL parsing differentials, 0.0.0.0/localhost
  aliases, IPv6 forms. Controls: canonical URL parsing, resolve-and-pin with
  re-validation per redirect hop, explicit private/loopback policy per
  assessment, tests for each escape class before Engine B ships.
- **Unauthorised or excessive testing:** missing/expired authorisation,
  budget overrun, concurrency storms, destructive operations. Controls:
  authorisation declaration required to create executable assessments;
  immutable scope; deterministic policy controller; request/concurrency/time
  budgets enforced in the broker, not the planner; destructive/password-
  guessing/uncontrolled-fuzzing operation classes do not exist in the
  catalogue.
- **Prompt injection / instruction smuggling:** imported reports, target
  pages, and scanner output instructing the AI or operator. Controls:
  content is data, never instructions; AI has no execution or policy
  authority; structured outputs schema-validated; UI escapes all imported
  strings.
- **Parser attacks:** zip bombs, huge/deep JSON, SARIF/CSV formula injection
  on export, XML entities if XML formats are added. Controls: size/depth/
  count limits, streaming where practical, safe parsers, CSV cell
  neutralisation on export, fuzz-ish regression fixtures.
- **Secret leakage:** credentials in logs, reports, evidence, AI prompts,
  error messages. Controls: redaction at ingestion and rendering, secret
  references instead of values, log scrubbing tests with planted canaries,
  cloud AI opt-in with minimisation and send-logging.
- **Tool execution compromise:** adapter subprocess escapes, argument
  injection, environment leakage. Controls: argv arrays only (no shell),
  allowlisted flags/templates, scrubbed env, cwd jail, timeouts/resource
  limits, narrow per-adapter permissions. **Known limitation:** this build
  environment has no Docker; subprocess isolation is weaker than container
  isolation and must be documented honestly in the UI/docs. Adapter
  execution stays off until Phase 3 review.
- **Evidence tampering / false confidence:** edited records, forged
  verification, stale scope. Controls: content hashes on artefacts,
  append-only audit events, scope versioning, verification records bound to
  evidence hashes, Confirmed gated in domain logic.
- **Local web UI attacks:** the platform UI itself (CSRF, DNS rebinding
  against loopback service, stored XSS from evidence). Controls: loopback
  bind by default, Host/Origin checks, CSRF tokens, output encoding,
  no inline rendering of imported HTML.
- **Supply chain:** dependency compromise, licence violations (copyleft
  code copied into an Apache-2.0 codebase). Controls: minimal dependencies,
  pinned versions with hashes, licence audit gate, adapters as external
  processes rather than copied code, no AGPL/GPL code incorporation without
  legal review.

## Explicit non-goals

No arbitrary exploit execution, no unrestricted shell for AI, no automatic
production testing, no scanning of targets without recorded authorisation,
no claim that untested areas are secure.
