# Security policy

"Open Security Evidence Platform" is a working name; the final product
name and copyright holder are still to be decided. This policy covers
vulnerabilities **in this platform itself** (policy/scope bypass, import
parsing flaws, web UI issues, AI-gateway data leaks, and similar). It does
not cover vulnerabilities in systems you assess with it — report those to
the system owner through their own disclosure process.

## Reporting a vulnerability

Please report privately, not in a public issue.

- Once the project is published, use the repository's **private
  vulnerability reporting** feature (for example, GitHub's "Report a
  vulnerability" under the Security tab) if it is enabled.
- Until then — or if private reporting is not available — contact the
  project owner directly through the channel you received the code from,
  and say you have a security report so it can be handled privately.

No dedicated security email address exists yet; one will be added here if
and when it is set up. Please do not send reports to addresses guessed
from the project name.

A useful report includes:

- A description of the issue and its impact (for example, "redirect to an
  out-of-scope host is followed without re-checking policy").
- Steps to reproduce against a local instance and a local target you
  control, with versions (project version, Python version, OS).
- Any proof-of-concept input (for example, a crafted import file). Redact
  real credentials and third-party data.

## What to expect

- Acknowledgement that the report was received, once the owner has seen
  it. This is a small project; response times are best-effort and no SLA
  is promised.
- A fix or mitigation in a subsequent release, with credit to the
  reporter if they want it, once the fix is available.
- Please allow a reasonable window for a fix before public disclosure,
  and coordinate timing with the owner. If a report is not acknowledged
  after a reasonable effort through the channels above, disclosing
  responsibly on your own judgement is understandable.

## Scope notes

- The web UI has no authentication in V1 and is designed for loopback,
  single-user use (see [docs/SECURITY_GUIDE.md](docs/SECURITY_GUIDE.md)).
  "Anyone who can reach the port can use the UI" is a documented
  limitation, not a vulnerability — but bypasses of the implemented
  Host/Origin allowlists or CSRF protection are in scope.
- Reports that require the operator to have already authorised the
  target and approved the operation, and then merely show the approved
  low-risk check running, are working as designed.
- Scanner execution is disabled in V1; there is no external-tool sandbox
  to escape. Import-parser memory-safety or resource-exhaustion issues
  beyond the documented size/record/depth limits are in scope.

## Supported versions

Only the latest release is supported. V1 (1.0.0) is the current release;
fixes land on top of it rather than as backports to older versions, of
which there are none.
