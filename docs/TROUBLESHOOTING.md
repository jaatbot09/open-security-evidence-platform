# Troubleshooting

## `osep: command not found`
Activate the venv or use the full path: `.venv/bin/osep ...`. Reinstall with
`.venv/bin/pip install -e ".[dev]"` from the project root.

## Database errors / missing tables
Run `.venv/bin/osep init-db` (Alembic migration). Check `OSEP_DATA_DIR`
points where you expect; default is `~/.local/share/osep`.

## Assessment run blocked: private/loopback denied
Scope targets resolving to private/loopback addresses are denied unless the
assessment was created with `--allow-private` (CLI) or the checkbox (UI).
That is intentional fail-closed behaviour for local testing targets.

## Import rejected
Check the error message: size limit 10 MiB, 10000 records, nesting depth 40,
UTF-8 only. CSV needs a title/name/finding column. Use `--format` if
auto-detection picks wrong (zap/nuclei/sarif/json/jsonl/csv).

## AI suggestions unavailable
AI is disabled by default. Set `OSEP_AI_PROVIDER=ollama` with a running
local Ollama, or `cloud` plus `OSEP_AI_BASE_URL`, `OSEP_AI_MODEL` and the
API key env var. Failures degrade to deterministic mode by design; check
audit events for `ai.unavailable`.

## UI returns 400 Host not allowed
The Host header must be in `OSEP_ALLOWED_HOSTS` (default
127.0.0.1, localhost, testserver). This guards against DNS-rebinding
against the loopback UI. Add your hostname explicitly if you proxy it —
and put authentication in front; the UI itself has none.

## Port already in use
`osep serve --port 8877` or set `OSEP_PORT`.

## Tests
`.venv/bin/python -m pytest -q` — 38 tests, loopback-only test servers.
