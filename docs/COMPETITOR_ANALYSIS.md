# Competitor Analysis — Phase 0 (2026-12-30)

Method: public documentation and repository metadata via web search.
"Verified" below means stated by the project's own docs/repo metadata as
found in search results; it does not mean hands-on tested by us.
Anything else is marked Assumption. No competitor code, branding, or
documentation is copied. This project does not claim to be first at
autonomous security agents, evidence platforms, or verification.

## Established projects

### OWASP DefectDojo — Verified (project docs)
- Vulnerability management / ASPM platform; **does not scan itself**;
  imports results from 500+ tools (docs claim), deduplicates into Findings,
  triage/track/report; import by UI, REST API, CI, connectors.
- Community Edition BSD-3-Clause, self-hosted; Pro commercial edition.
- Implication: Engine A import/dedup is a solved, crowded space. Competing
  on parser count is pointless. Differentiation must come from verification,
  provenance depth, and the autonomous-investigation link, not import breadth.

### Faraday (Infobyte) — Verified (repo metadata/README)
- Open-source vulnerability manager; aggregates and normalises scanner data
  into a multiuser workspace; agents/dispatcher launch tools; GPL-3.0.
- Implication: aggregation + orchestration exists under copyleft. We must
  not copy code; external-process/report-level interop only, with legal
  review before any deeper integration.

### Vigilo (CERT-EU) — Verified (repo README)
- AI-driven assessment of own applications; white-box (source review,
  verified patches) and grey-box (autonomous agents on running app with
  test accounts/session); "proves what it finds"; multi-user web platform;
  EUPL-1.2; explicitly experimental, human review required.
- Implication: autonomous assessment with evidence already exists from a
  credible public-sector team. Our hypothesis cannot be "agents that prove
  findings". Possible differentiation: tool-independent evidence core that
  also ingests third-party scanner claims and re-verifies them, local-first
  single-operator maintainer workflow, deterministic policy controller as
  the centre rather than agent autonomy. This is a hypothesis to test,
  not a proven gap. Assumption: Vigilo's import/evidence model for external
  scanner reports is limited — unverified, must check before claiming.

### ZAP (formerly OWASP ZAP) — Verified (multiple sources)
- Web app scanner/proxy, passive + active scan, spider, API, headless
  automation; Apache-2.0 (now under Checkmarx stewardship, licence
  unchanged per sources).
- Role for us: integration target (report import first, controlled
  execution later), not a competitor to rebuild.

### Nuclei (ProjectDiscovery) — Verified (official repo/docs)
- Template-based scanner (HTTP/DNS/network/SSL/JS/code/file/headless
  protocols), large template library; engine and templates MIT per official
  ProjectDiscovery sources. An earlier third-party AGPL claim was not
  corroborated by primary sources. Operational risk remains: some templates
  fuzz or may cause denial of service (tagged, excluded by default upstream),
  code-protocol templates exist, full template runs generate thousands of
  requests.
- Role for us: restricted adapter with reviewed low-impact templates only,
  protocol allowlist, code/unsigned/fuzzing templates disabled, request
  budgets enforced by our broker — after isolation review.

### reconFTW — Verified (project docs/FAQ)
- Bash recon orchestration framework chaining many tools (subdomain enum,
  OSINT, vuln checks); MIT per project FAQ. Its component tools carry
  their own licences — the framework licence does not cover them.
- Role for us: deferred; only after core web/API workflow is stable, and
  only with per-component licence/scope review. Recon breadth conflicts
  with our bounded-scope model by default.

## Differentiation hypothesis (to be tested, not claimed)

A tool-independent evidence system connecting imported findings and
autonomous investigations, with traceable provenance, independent
verification, and maintainer-focused remediation/retesting — local-first,
policy-controlled, useful with AI disabled.

Falsification checks before building marketing claims:
1. Does DefectDojo/Faraday already provide verification/retest evidence
   chains comparable to our design? (Check docs hands-on in Phase 2.)
2. Does Vigilo ingest and re-verify third-party scanner claims, or only
   its own agents' findings? (Read its docs/repo in Phase 2.)
3. Would maintainers prefer this over DefectDojo + ZAP + scripts?
   (No user evidence yet — do not invent users or demand.)
