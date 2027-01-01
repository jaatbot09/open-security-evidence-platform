# Licence Audit — V1 (2026-12-30)

Target licence: Apache-2.0 (LICENSE file present; final product name and
copyright holder still to be decided by the owner — see NOTICE). This audit
records dependency licences from installed package metadata in the project
venv. It is an engineering record, not legal advice, and does not by itself
claim legal compliance.

No third-party code is copied into this codebase. ZAP (Apache-2.0) and
Nuclei (MIT) are not bundled or executed in V1; only report import adapters
exist. Faraday (GPL-3.0) and Vigilo (EUPL-1.2) code is not used. SARIF is
implemented against the OASIS standard format; no SARIF library or spec
text is copied.

Notes:
- certifi is MPL-2.0 (file-level copyleft); used unmodified as a transitive
  dependency of httpx/requests. Do not modify its files in place.
- All other runtime dependencies are permissive (MIT / BSD / Apache-2.0 /
  PSF) per metadata below.
- pip-audit on 2026-12-30 initially found 15 known vulnerabilities in
  jinja2 3.1.5, pytest 8.3.4, python-multipart 0.0.20 and starlette 0.41.3.
  Direct dependencies were upgraded and re-pinned; a re-run reported
  "No known vulnerabilities found" (the project itself is skipped as it is
  not on PyPI).

## Direct dependencies (pinned in pyproject.toml)

| Package | Version | Licence (pip metadata) |
|---|---|---|
| alembic | 1.20.1 | MIT |
| fastapi | 0.170.4 | MIT |
| httpx | 0.29.0 | BSD-3-Clause |
| pip-audit (dev) | 2.10.1 | Apache-2.0 |
| Jinja2 | 3.1.6 | BSD License |
| pydantic | 2.14.4 | MIT |
| pytest (dev) | 9.2.0 | MIT |
| python-multipart | 0.0.37 | Apache-2.0 |
| SQLAlchemy | 2.1.10 | MIT |
| uvicorn | 0.58.0 | BSD-3-Clause |

## Transitive / dev-tool dependencies present in the venv

| Package | Version | Licence (pip metadata) |
|---|---|---|
| annotated-doc | 0.0.7 | MIT |
| annotated-types | 0.9.0 | MIT |
| anyio | 4.17.0 | MIT |
| boolean.py | 5.0 | BSD-2-Clause |
| CacheControl | 0.15.0 | Apache-2.0 |
| certifi | 2026.11.20 | MPL-2.0 |
| charset-normalizer | 3.5.3 | MIT |
| click | 8.5.1 | BSD-3-Clause |
| cyclonedx-python-lib | 7.6.2 | Apache-2.0 |
| defusedxml | 0.7.1 | PSFL |
| filelock | 4.7.0 | MIT |
| greenlet | 3.5.6 | MIT AND PSF-2.0 |
| h11 | 0.16.0 | MIT |
| html5lib | 1.1 | MIT License |
| httpcore | 1.0.9 | BSD-3-Clause |
| idna | 3.22 | BSD-3-Clause |
| iniconfig | 2.3.1 | MIT |
| license-expression | 30.4.4 | Apache-2.0 |
| Mako | 1.4.3 | MIT |
| markdown-it-py | 4.4.0 | MIT License |
| MarkupSafe | 3.0.4 | BSD-3-Clause |
| mdurl | 0.1.2 | MIT License |
| msgpack | 1.2.4 | Apache-2.0 |
| opentelemetry-api | 1.46.2 | Apache-2.0 |
| packageurl-python | 0.17.6 | MIT |
| packaging | 26.4 | Apache-2.0 OR BSD-2-Clause |
| pip | 26.3.1 | MIT |
| pip-requirements-parser | 32.0.1 | MIT |
| pip_api | 0.0.35 | Apache Software License |
| platformdirs | 4.16.0 | MIT |
| pluggy | 1.7.0 | MIT |
| py-serializable | 1.1.2 | Apache-2.0 |
| pydantic_core | 2.50.5 | MIT |
| Pygments | 2.21.1 | BSD-2-Clause |
| pyparsing | 3.3.4 | MIT |
| requests | 2.34.2 | Apache-2.0 |
| rich | 15.0.0 | MIT |
| six | 1.17.0 | MIT |
| sortedcontainers | 2.4.0 | Apache 2.0 |
| starlette | 1.11.2 | BSD-3-Clause |
| toml | 0.10.2 | MIT |
| tomli | 2.5.0 | MIT |
| tomli_w | 1.2.0 | MIT License |
| typing-inspection | 0.4.5 | MIT |
| typing_extensions | 4.16.0 | PSF-2.0 |
| urllib3 | 2.8.1 | MIT |
| webencodings | 0.6.1 | BSD License |
