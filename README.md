# Open Security Evidence Platform (working name)

Local-first, open-source web/API security platform for developers and
maintainers. Two engines over one shared evidence core:

- **Engine A — Evidence Integration:** import JSON, JSONL, SARIF, CSV,
  ZAP JSON and Nuclei JSONL reports; originals preserved by SHA-256 hash,
  claims normalised with provenance and deduplication. Imported claims
  start **Unverified** — never automatically confirmed.
- **Engine B — Bounded Autonomous Assessment:** explicitly authorised,
  policy-controlled, low-risk GET checks (security headers, cookie flags,
  CORS, banner, directory listing, discovery) with hypothesis verification
  and coverage reporting (tested/skipped/blocked/untested). Approval-required
  checks (e.g. exposed `/.git/HEAD`) never run without human approval.
  Denied operation classes (exploitation, brute force, fuzzing, shell)
  do not exist in the catalogue.

Absence of evidence is never presented as proof of security. AI assistance
is optional, disabled by default, local-first; the deterministic policy
controller — not the AI — decides what may run.

## Quick start

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/osep init-db
.venv/bin/osep serve            # http://127.0.0.1:8765
```

CLI workflow and configuration: [docs/INSTALL.md](docs/INSTALL.md),
[docs/CLI.md](docs/CLI.md), [docs/CONFIGURATION.md](docs/CONFIGURATION.md).
Security model: [docs/SECURITY_GUIDE.md](docs/SECURITY_GUIDE.md).
V1 verification evidence: [docs/ACCEPTANCE.md](docs/ACCEPTANCE.md).

## V1 limitations (honest scope)

- External scanner **execution** (ZAP/Nuclei binaries) is disabled in V1 —
  report import adapters only. No Docker isolation is assumed.
- The web UI has no user authentication; it binds to loopback by default
  and must not be exposed to a network without a reverse proxy you control.
- DNS is validated at policy time but connections are not IP-pinned;
  see THREAT_MODEL.md for the residual rebinding limitation.
- Final product name and copyright holder are still to be decided;
  the name is configurable (`OSEP_PRODUCT_NAME`).

## Licence

Apache-2.0 target; see LICENSE, NOTICE and docs/LICENCE_AUDIT.md.
