# Contributing

Thanks for your interest. "Open Security Evidence Platform" is a working
name — the final product name and the copyright holder are still to be
decided, and the licence target (Apache-2.0, per `pyproject.toml`) is not
finalised until the licence review completes. Please keep that in mind:
contributions may be relicensed or renamed along with the project, and by
contributing you agree your contribution can be distributed under the
project's eventual open-source licence.

## Ground rules

These are product invariants, not preferences. Changes that break them
will not be accepted:

1. **Authorisation first.** No operation runs without an explicit
   authorisation declaration and an in-scope target.
2. **The policy controller is deterministic and AI-independent.** AI may
   propose; it never permits. Denied operation classes (exploitation,
   brute force, fuzzing, destructive actions, payload injection, shell/
   subprocess execution, port scanning) have no execution path.
3. **Imported claims start Unverified.** No importer, adapter, or AI
   output may create a Confirmed finding.
4. **Absence of evidence is not proof of security.** UI, reports, and
   docs must never claim otherwise.
5. **AI is optional and off by default.** The platform must stay fully
   useful with AI disabled; cloud AI requires explicit opt-in, redaction,
   and send-logging.
6. **No external targets in development or tests.** Use local fixtures
   and in-process transports with known ground truth only. Never point
   tests, examples, or demos at a third-party system.
7. **No scanner execution without isolation design.** V1 imports reports
   only. Executing external tools (ZAP, Nuclei, …) needs a reviewed
   isolation design first — there is no Docker assumption to lean on.
8. **Honest scope.** Do not claim features, coverage, or verification
   that the code does not actually implement and test.

## Development setup

Requires Python 3.12+.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
osep init-db
pytest
```

See [docs/INSTALL.md](docs/INSTALL.md) for running the app and
[docs/CONFIGURATION.md](docs/CONFIGURATION.md) for settings. Use a
throwaway data directory for experiments (`osep --data-dir /tmp/osep-dev …`
or `OSEP_DATA_DIR`).

## Making changes

- Keep changes small and focused; match the existing style of the module
  you are touching.
- Add or update tests for behaviour you change, and run the full suite
  (`pytest`) before submitting. Security-relevant changes (policy, scope,
  broker, ingest, AI gateway, web guards) need tests that cover the
  denied/blocked paths, not just the happy path.
- Update the docs in the same change when behaviour, CLI, or
  configuration changes ([docs/CLI.md](docs/CLI.md),
  [docs/CONFIGURATION.md](docs/CONFIGURATION.md),
  [docs/SECURITY_GUIDE.md](docs/SECURITY_GUIDE.md),
  [CHANGELOG.md](CHANGELOG.md)).
- New dependencies need a licence check first: record the licence and
  confirm compatibility with the Apache-2.0 target before adding anything
  to `pyproject.toml`. Prefer the standard library where it is genuinely
  sufficient. Copyleft tools are integrated only as external processes or
  report sources, never as copied code, without explicit legal review.
- Do not hard-code the product name into domain logic, schemas, or
  artefact formats; it is configurable (`OSEP_PRODUCT_NAME`).
- Never commit secrets, API keys, real target data, or real scanner
  reports. Example fixtures must be clearly labelled demo data against
  local addresses.

## Reporting bugs and proposing features

Use the repository's issue tracker once the project is published. Until
then, contact the project owner through whatever channel you received the
code from. For security vulnerabilities, follow [SECURITY.md](SECURITY.md)
instead of opening a public issue.

A good bug report includes: what you did (exact commands), what you
expected, what happened, and your Python version and OS. Redact any
target URLs, credentials, or evidence content that is not yours to share.
