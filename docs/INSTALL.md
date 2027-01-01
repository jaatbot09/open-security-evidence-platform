# Install — Open Security Evidence Platform (working name)

> "Open Security Evidence Platform" is a working name. The final product name
> and the copyright holder are still to be decided; the displayed name is
> configurable (see [CONFIGURATION.md](CONFIGURATION.md)).

This is a local-first application: it runs on your own machine, stores its
data in a local SQLite database, and binds to loopback by default. There is
no hosted service and no account to create.

## Requirements

- Python **3.12 or newer** (declared in `pyproject.toml` as
  `requires-python = ">=3.12"`).
- `pip` and the standard-library `venv` module.
- No Docker is required, and none is used. V1 has no container image.
- No external scanner binaries are required. **Scanner execution is disabled
  in V1**: tools such as ZAP or Nuclei are never launched by this platform.
  You run scanners yourself, elsewhere, and import their report files
  (see the import formats below).
- No AI provider is required. **AI is disabled by default** and every core
  feature works without it.

## Install from source

From the project root:

```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

The `[dev]` extra adds the test/development tools (`pytest`, `pip-audit`).
If you only want to run the application, `pip install -e .` is enough.

Installing provides the `osep` command-line entry point.

## Initialise the database

```bash
osep init-db
```

This runs the Alembic migrations and creates the SQLite database
(`osep.db`) and the evidence directory under the data directory
(default `~/.local/share/osep`; override with `--data-dir` or
`OSEP_DATA_DIR`). `osep migrate` is an alias for the same command and is
safe to re-run after upgrading.

## Start the web UI

```bash
osep serve
```

Then open <http://127.0.0.1:8765>. The server binds to `127.0.0.1` by
default. The web UI has **no login** — it is designed for single-user,
loopback use. Do not expose it to a network you do not control; see
[SECURITY_GUIDE.md](SECURITY_GUIDE.md). Host/origin checks and CSRF tokens
are enforced, and only hosts listed in `OSEP_ALLOWED_HOSTS` are accepted.

Use `osep serve --host … --port …` or `OSEP_HOST` / `OSEP_PORT` to change
the bind address (see [CONFIGURATION.md](CONFIGURATION.md)).

## CLI quickstart (local target)

The example below assesses a local test app you control. Start any local
HTTP server first, for example:

```bash
python3 -m http.server 8000 --bind 127.0.0.1
```

Then, in another terminal (with the virtualenv active):

```bash
# 1. Create the database (once)
osep init-db

# 2. Create an assessment. An explicit authorisation declaration and at
#    least one authorised target are mandatory. --allow-private is required
#    for loopback/private targets and is off by default.
osep create-assessment \
  --name "Local demo" \
  --authorisation "I own this local test app and authorise low-risk checks against it." \
  --target http://127.0.0.1:8000 \
  --allow-private

# 3. (Optional) Import a scanner report. Imported claims start Unverified.
osep import 1 examples/generic.json

# 4. Plan and run the bounded, policy-controlled low-risk checks.
osep plan 1
osep run-assessment 1

# 5. Review findings and any pending approvals.
osep list-findings 1
osep list-approvals

# 6. Export a report (json | html | csv).
osep export-report 1 --format html --out report.html
```

Only assess systems you own or are explicitly authorised to test. The
platform records your authorisation declaration, but it cannot verify it —
that responsibility is yours.

### Import formats

`osep import <assessment_id> <file> [--format …]` auto-detects the format
from the filename/content, or accepts an explicit `--format` of `json`,
`jsonl`, `sarif`, `csv`, `zap`, or `nuclei`. Demo fixtures for each format
live in `examples/` (`generic.json`, `findings.csv`, `sample.sarif`,
`zap.json`, `nuclei.jsonl`). These are demonstration data, not real
findings.

## Defaults worth knowing

- **AI disabled.** `OSEP_AI_PROVIDER` defaults to `disabled`. Nothing is
  sent to any AI provider unless you explicitly configure one. See
  [CONFIGURATION.md](CONFIGURATION.md) and
  [SECURITY_GUIDE.md](SECURITY_GUIDE.md).
- **Scanner execution disabled.** V1 only imports report files; it never
  runs ZAP, Nuclei, or any other external tool.
- **Loopback only.** The web UI binds to `127.0.0.1:8765` by default.
- **Private targets denied by default.** Checks against
  private/loopback/reserved addresses are refused unless the assessment
  scope explicitly allows them (`--allow-private`).

## Running the tests

```bash
pip install -e ".[dev]"
pytest
```

Tests use local fixtures and in-process transports only; they do not
contact external targets.
