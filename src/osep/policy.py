from __future__ import annotations
from dataclasses import dataclass, field
from .scope import canonical_url, host_of, is_private_host, url_in_scope, ScopeError

# Approved low-risk check catalogue. Anything not listed is Denied.
# class: auto = may run automatically under policy; approval = human approval
# required each time. Destructive/exploit/password-guessing/fuzzing classes
# deliberately do not exist.
CHECK_CATALOGUE = {
    "discovery": ("auto", "Fetch in-scope page for surface discovery (GET)"),
    "robots": ("auto", "Fetch /robots.txt (GET)"),
    "sitemap": ("auto", "Fetch /sitemap.xml (GET)"),
    "openapi_discovery": ("auto", "Fetch common OpenAPI document paths (GET)"),
    "security_headers": ("auto", "Inspect security response headers"),
    "cookie_flags": ("auto", "Inspect Set-Cookie flags"),
    "cors_check": ("auto", "Inspect CORS response headers"),
    "server_banner": ("auto", "Record Server/X-Powered-By banner disclosure"),
    "directory_listing": ("auto", "Check for directory-listing indicators in fetched page"),
    "tls_posture": ("auto", "Record TLS scheme posture from URL/response"),
    "exposed_path": ("approval", "Existence check for sensitive exposed path (e.g. /.git/HEAD)"),
    "retest": ("auto", "Re-fetch asset to retest a finding"),
}
DENIED_CHECKS = {"exploit", "brute_force", "password_guessing", "fuzzing", "destructive",
                 "sql_injection", "xss_payload", "shell", "subprocess", "port_scan"}

@dataclass
class OperationRequest:
    check_id: str
    url: str
    method: str = "GET"
    requested_by: str = "engine"  # engine|operator|ai — AI requests get no extra rights

@dataclass
class PolicyDecision:
    decision: str  # allowed|approval_required|denied
    reasons: list = field(default_factory=list)
    canonical_url: str = ""

class PolicyController:
    """Deterministic, AI-independent. AI output can only ever arrive here as
    an OperationRequest; it cannot alter scope, budgets, or this logic."""
    def __init__(self, resolver=None):
        self.resolver = resolver

    def evaluate(self, assessment, scope, op: OperationRequest,
                 requests_used: int = 0, approved: bool = False) -> PolicyDecision:
        reasons = []
        if assessment is None or not (assessment.authorisation or "").strip():
            return PolicyDecision("denied", ["No explicit authorisation declaration on assessment"])
        if scope is None or not scope.targets:
            return PolicyDecision("denied", ["Assessment has no authorised scope targets"])
        if op.check_id in DENIED_CHECKS or op.check_id not in CHECK_CATALOGUE:
            return PolicyDecision("denied", [f"Check {op.check_id!r} is not in the approved low-risk catalogue"])
        if op.method.upper() not in ("GET", "HEAD", "OPTIONS"):
            return PolicyDecision("denied", [f"Method {op.method} not permitted for bounded checks"])
        try:
            canon = canonical_url(op.url)
        except ScopeError as e:
            return PolicyDecision("denied", [str(e)])
        ok, why = url_in_scope(canon, scope.targets, scope.excluded_paths)
        if not ok:
            return PolicyDecision("denied", [f"Out of scope: {why}"], canon)
        if requests_used >= scope.max_requests:
            return PolicyDecision("denied", [f"Request budget exhausted ({scope.max_requests})"], canon)
        private, ips = is_private_host(host_of(canon), resolver=self.resolver)
        if private and not scope.allow_private:
            return PolicyDecision("denied",
                [f"Host resolves to private/loopback/reserved address ({', '.join(ips) or 'unresolvable'}) "
                 "and scope does not allow private targets"], canon)
        cls, _desc = CHECK_CATALOGUE[op.check_id]
        if cls == "approval" and not approved:
            return PolicyDecision("approval_required",
                [f"Check {op.check_id} requires human approval"], canon)
        reasons.append("Authorised, in scope, approved check class, within budget")
        if approved and cls == "approval": reasons.append("Human approval recorded")
        return PolicyDecision("allowed", reasons, canon)
