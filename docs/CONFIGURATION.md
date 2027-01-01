# Configuration — Open Security Evidence Platform (working name)

Configuration is read from environment variables at startup
(`Settings.from_env()` in `src/osep/config.py`). There is no configuration
file. The product name is a working name and is configurable via
`OSEP_PRODUCT_NAME`; the final name and copyright holder are still to be
decided.

## Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `OSEP_PRODUCT_NAME` | `Open Security Evidence Platform` | Display name used in the web UI, CLI help, and reports. Branding only; it does not affect behaviour or data formats. |
| `OSEP_DATA_DIR` | `~/.local/share/osep` | Directory holding the SQLite database (`osep.db`) and the `evidence/` store. `~` is expanded. The CLI `--data-dir` flag overrides this for a single invocation. |
| `OSEP_HOST` | `127.0.0.1` | Bind address for `osep serve`. Loopback by default. The web UI has no login; see [SECURITY_GUIDE.md](SECURITY_GUIDE.md) before changing this. |
| `OSEP_PORT` | `8765` | Port for `osep serve`. Must be in 1–65535; an out-of-range value is an error at startup. |
| `OSEP_ALLOWED_HOSTS` | `127.0.0.1,localhost,testserver` | Comma-separated list of `Host` header values the web UI accepts (also used for the `Origin` check on POSTs). Values are trimmed and lower-cased. Requests with any other host are rejected. If you bind to another address, add that hostname here or the UI will refuse requests. |
| `OSEP_AI_PROVIDER` | `disabled` | AI provider: `disabled`, `ollama`, or `cloud`. Any other value is an error at startup. AI is optional; all core features work with it disabled. |
| `OSEP_AI_BASE_URL` | `http://127.0.0.1:11434` | Base URL of the AI provider. For `ollama` this is your local Ollama server (requests go to `<base>/api/generate`). For `cloud` it must point at an OpenAI-compatible chat-completions endpoint (`<base>/chat/completions`); there is no default cloud endpoint, so you must set this explicitly to use `cloud`. |
| `OSEP_AI_MODEL` | *(empty)* | Model name sent to the provider. If empty, the code falls back to `llama3.1` for Ollama and `default` for cloud; set it explicitly to control which model is used. |
| `OSEP_AI_API_KEY` | *(unset)* | API key for the `cloud` provider only, sent as a Bearer token. Read from the environment at request time; never stored in the database. If `OSEP_AI_PROVIDER=cloud` and this is unset, AI suggestions fail gracefully and the deterministic workflow continues. Not used by `disabled` or `ollama`. |

Example — local Ollama, custom data directory:

```bash
export OSEP_DATA_DIR="$HOME/osep-data"
export OSEP_AI_PROVIDER=ollama
export OSEP_AI_BASE_URL=http://127.0.0.1:11434
export OSEP_AI_MODEL=llama3.1
osep serve
```

Example — cloud provider (explicit opt-in; redacted, minimised observation
summaries are sent — see [SECURITY_GUIDE.md](SECURITY_GUIDE.md)):

```bash
export OSEP_AI_PROVIDER=cloud
export OSEP_AI_BASE_URL=https://provider.example/v1
export OSEP_AI_MODEL=your-model-name
export OSEP_AI_API_KEY=...        # from your secret store, not committed
osep run-assessment 1 --use-ai
```

Note that configuring a provider is not enough on its own: AI suggestions
are only requested when you ask for them (for example
`osep run-assessment --use-ai`). With the default `disabled` provider, no
AI endpoint is ever contacted.

## Settings that are not environment-configurable in V1

The following limits exist in `Settings` with fixed defaults and currently
have **no** environment variable. They are listed here so the behaviour is
not a surprise:

| Setting | Default | Effect |
|---|---|---|
| `max_import_bytes` | 10 MiB (10485760 bytes) | Import files larger than this are rejected. |
| `max_import_records` | 10000 | Imports producing more records than this are rejected. |
| `max_nesting_depth` | 40 | JSON nesting deeper than this is rejected during import parsing. |
| `ai_timeout_seconds` | 30.0 | Timeout for AI provider requests. |
| `ai_api_key_env` | `OSEP_AI_API_KEY` | Name of the environment variable the cloud API key is read from. |

Per-assessment limits (request budget, concurrency, timeout, rate limit,
response-size cap, excluded paths, private-target allowance) are part of
each assessment's scope, not global configuration; see
[CLI.md](CLI.md) and [SECURITY_GUIDE.md](SECURITY_GUIDE.md).

## Data layout

Under `OSEP_DATA_DIR`:

- `osep.db` — SQLite database (assessments, scopes, findings, evidence
  metadata, approvals, audit log).
- `evidence/` — content-addressed store of original imported artefacts,
  keyed by SHA-256.

Back up the whole data directory to preserve an assessment's provenance
chain; the database alone does not contain the original report files.
