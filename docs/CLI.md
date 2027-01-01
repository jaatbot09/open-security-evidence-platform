# CLI reference — Open Security Evidence Platform (working name)

The `osep` command is installed by the package (see
[INSTALL.md](INSTALL.md)). It is a thin front end over the same services
the web UI uses, so policy, scope, and approval rules apply identically.

```text
osep [--data-dir DIR] <command> [options]
```

Global option:

- `--data-dir DIR` — data directory for this invocation. Overrides
  `OSEP_DATA_DIR`; default is `~/.local/share/osep`. It must appear
  **before** the subcommand.

Exit codes: `0` on success, `2` on a handled error (invalid input,
policy/service refusal, missing import file), with the message on stderr.
Argument-parsing errors exit with argparse's standard code `2` as well.

IDs (`assessment_id`, `approval_id`, `operation_id`, `finding_id`) are the
integers printed by the `list-*` commands and by creation commands.

## Database

### `osep init-db`

Run Alembic migrations, creating the database if needed. Prints the
database path. Safe to re-run.

```bash
osep init-db
```

### `osep migrate`

Alias for `init-db`.

```bash
osep migrate
```

## Assessments

### `osep create-assessment`

Create an assessment with an explicit authorisation declaration and an
authorised scope. Both are mandatory; creation fails without them.

| Option | Required | Default | Meaning |
|---|---|---|---|
| `--name` | yes | — | Assessment name. |
| `--authorisation` | yes | — | Your explicit authorisation declaration (free text, stored with the assessment). |
| `--target` | yes, repeatable | — | Authorised base URL. Repeat for multiple targets. Only `http`/`https` URLs without embedded credentials are accepted. |
| `--description` | no | `""` | Free-text description. |
| `--allow-private` | no | off | Allow checks against private/loopback/reserved addresses. Required for local targets; leave off otherwise. |
| `--exclude-path` | no, repeatable | none | Path prefix excluded from scope, e.g. `/admin`. |
| `--max-requests` | no | `200` | Request budget for bounded checks (1–10000). |

Prints JSON: `{"assessment_id": …, "name": …}`.

```bash
osep create-assessment \
  --name "Local demo" \
  --authorisation "I own this local test app and authorise low-risk checks against it." \
  --target http://127.0.0.1:8000 \
  --allow-private \
  --exclude-path /admin \
  --max-requests 100
```

### `osep list-assessments`

List assessments as tab-separated `id`, `status`, `name`, one per line.

```bash
osep list-assessments
```

## Evidence import

### `osep import <assessment_id> <file> [--format FORMAT]`

Import a scanner report file into an assessment. The original file is
preserved in the evidence store by SHA-256; every imported claim becomes
an **Unverified** finding — importing never confirms a vulnerability.
External scanners are not executed; this only reads a file you produced.

`--format` is one of `json`, `jsonl`, `sarif`, `csv`, `zap`, `nuclei`.
Without it, the format is detected from the filename and content
(`.sarif`, `.csv`, `.jsonl`/`.ndjson` — Nuclei if records carry
`template-id` — and `.json`, with SARIF/ZAP sniffing). Limits: 10 MiB
file size, 10000 records (see [CONFIGURATION.md](CONFIGURATION.md)).

Prints a JSON summary (import id, format, SHA-256, record/created/
duplicate/conflict counts, tool name/version where known).

```bash
osep import 1 examples/zap.json
osep import 1 report.jsonl --format nuclei
```

### `osep manual-evidence <assessment_id> --title TITLE --content TEXT [--asset-url URL] [--severity SEVERITY]`

Record a manually observed claim with its evidence text. Like imports,
manual evidence starts **Unverified**.

```bash
osep manual-evidence 1 \
  --title "Admin page reachable without login (observed)" \
  --content "GET /admin returned 200 with the user list while logged out." \
  --asset-url http://127.0.0.1:8000/admin \
  --severity high
```

Prints JSON: `{"finding_id": …, "state": "Unverified"}`.

### `osep list-findings [assessment_id]`

List findings (optionally only one assessment's) as tab-separated `id`,
`state`, `severity/confidence`, `title`.

```bash
osep list-findings
osep list-findings 1
```

## Bounded assessment

### `osep plan <assessment_id>`

Create the check plan for an assessment without executing anything.
Approval-class checks (currently the exposed-sensitive-path check) are
queued as operations pending human approval rather than run.

Prints JSON: `{"operations": …, "pending_approval": …}`.

```bash
osep plan 1
```

### `osep run-assessment <assessment_id> [--use-ai]`

Run the bounded low-risk checks for an assessment. Every request passes
the deterministic policy controller (authorisation, scope, check class,
method, private-target rule, request budget); approval-class checks are
queued, never auto-executed. Prints a JSON run summary, including
coverage of areas that were skipped, blocked, or untested.

`--use-ai` additionally requests AI hypothesis suggestions. This only has
an effect if a provider is configured (`OSEP_AI_PROVIDER`); AI is disabled
by default, and suggestions are hypotheses only — they cannot confirm
findings, change scope, or execute anything.

```bash
osep run-assessment 1
osep run-assessment 1 --use-ai
```

### `osep retest <finding_id>`

Re-fetch the finding's asset (policy-checked, in scope) to retest it and
record the outcome. Prints a JSON result.

```bash
osep retest 3
```

## Approvals

### `osep list-approvals`

List approvals as tab-separated `id`, `status`, `kind`, and a truncated
subject. Kinds include approval-class operations and scope amendments
requested after execution has started.

```bash
osep list-approvals
```

### `osep decide-approval <approval_id> (--approve | --deny)`

Approve or deny a pending approval. Exactly one of `--approve` / `--deny`
must be given. Approving a scope amendment activates the new scope
version; approving an operation allows it to be executed (next command).
Prints JSON: `{"approval_id": …, "status": …}`.

```bash
osep decide-approval 2 --approve
osep decide-approval 3 --deny
```

### `osep execute-operation <operation_id>`

Execute one previously approved approval-class operation. The policy
controller re-evaluates the request at execution time; approval does not
bypass scope, budget, or private-target rules. Prints a JSON result.

```bash
osep execute-operation 5
```

## Reports

### `osep export-report <assessment_id> [--format json|html|csv] [--out PATH]`

Export the assessment report. Default format is `json`, printed to
stdout; `--out` writes to a file instead and prints `Wrote <path>`.
Reports distinguish confirmed, unverified, and rejected findings and
include coverage (skipped/blocked/untested areas). Absence of findings is
never reported as proof that a target is secure.

```bash
osep export-report 1
osep export-report 1 --format html --out report.html
osep export-report 1 --format csv --out findings.csv
```

## Web UI

### `osep serve [--host HOST] [--port PORT]`

Start the web UI. Defaults come from `OSEP_HOST` / `OSEP_PORT`
(`127.0.0.1:8765`). The UI has no login and is meant for loopback,
single-user use; see [SECURITY_GUIDE.md](SECURITY_GUIDE.md).

```bash
osep serve
osep serve --port 9000
```

## Backup, restore, integrity (V1.1 P0.3)

- `osep backup <file.zip>` — consistent SQLite snapshot + evidence
  artefacts + `manifest.json` with SHA-256 per entry. Refuses to overwrite
  an existing file. The CSRF secret is not backed up.
- `osep restore <file.zip> [--force]` — verifies manifest checksums, entry
  names (traversal refused), and SQLite integrity before writing anything;
  refuses a non-empty data directory without `--force`.
- `osep verify-integrity` — walks the evidence store, checks every stored
  file hashes to its name, and cross-checks DB artefact references.
  Exit code 0 when clean, 1 when problems are found (JSON report printed).
