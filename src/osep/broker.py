from __future__ import annotations
import threading, time
from dataclasses import dataclass, field
from urllib.parse import urljoin
import httpx
from .audit import audit
from .policy import OperationRequest, PolicyController
from .security import redact

@dataclass
class BrokerResponse:
    url: str; status_code: int; headers: dict; body: bytes
    redirect_chain: list = field(default_factory=list)
    @property
    def text(self): return self.body.decode("utf-8", "replace")

class BrokerDenied(Exception):
    def __init__(self, decision): super().__init__("; ".join(decision.reasons)); self.decision = decision

class ExecutionBroker:
    """The only outbound HTTP path for security testing. Every request and
    every redirect hop is re-evaluated by the policy controller."""
    def __init__(self, session, assessment, scope, transport=None, resolver=None):
        self.session = session; self.assessment = assessment; self.scope = scope
        self.policy = PolicyController(resolver=resolver)
        from sqlalchemy import func, select
        from .models import AuditEvent
        self.requests_used = session.scalar(
            select(func.count(AuditEvent.id)).where(
                AuditEvent.assessment_id == assessment.id,
                AuditEvent.action == "broker.request")) or 0
        self._sem = threading.BoundedSemaphore(max(1, scope.max_concurrency))
        self._last_request_at = 0.0
        self._client = httpx.Client(transport=transport, trust_env=False, follow_redirects=False,
                                    timeout=httpx.Timeout(scope.timeout_seconds),
                                    headers={"User-Agent": "OpenSecurityEvidencePlatform/1.0 (authorised assessment)"})
    def close(self): self._client.close()
    def __enter__(self): return self
    def __exit__(self, *a): self.close()

    def fetch(self, check_id, url, method="GET", approved=False, requested_by="engine") -> BrokerResponse:
        # Any broker fetch is execution: scope becomes immutable from here.
        if self.assessment.execution_started_at is None:
            from datetime import datetime, timezone
            self.assessment.execution_started_at = datetime.now(timezone.utc)
            self.session.commit()
        approved_url = url if approved else None
        current = url; chain = []
        deadline = time.monotonic() + max(30.0, self.scope.timeout_seconds * 6)
        for hop in range(6):
            op = OperationRequest(check_id=check_id, url=current, method=method, requested_by=requested_by)
            # Approval covers the exact approved URL only; redirect hops to
            # a different URL need their own approval decision.
            hop_approved = bool(approved and approved_url is not None
                                and current == approved_url)
            decision = self.policy.evaluate(self.assessment, self.scope, op,
                                            requests_used=self.requests_used, approved=hop_approved)
            audit(self.session, "policy.decision",
                  f"check={check_id} url={redact(current)} decision={decision.decision} "
                  f"reasons={'; '.join(decision.reasons)}",
                  actor=requested_by, assessment_id=self.assessment.id)
            if decision.decision != "allowed":
                self.session.commit()
                raise BrokerDenied(decision)
            self._rate_limit()
            with self._sem:
                self.requests_used += 1
                try:
                    with self._client.stream(method.upper(), decision.canonical_url) as resp:
                        body = b""
                        for chunk in resp.iter_bytes(chunk_size=65536):
                            if time.monotonic() > deadline:
                                raise httpx.TimeoutException("Total fetch deadline exceeded")
                            body += chunk
                            if len(body) > self.scope.max_response_bytes:
                                body = body[: self.scope.max_response_bytes]
                                break
                        headers = {k.lower(): v for k, v in resp.headers.items()}
                        # Preserve multiple Set-Cookie values joined for flag inspection.
                        cookies = resp.headers.get_list("set-cookie") if hasattr(resp.headers, "get_list") else []
                        if cookies: headers["set-cookie"] = "\n".join(cookies)
                        status = resp.status_code
                except httpx.HTTPError as e:
                    audit(self.session, "broker.error", f"check={check_id} url={redact(current)} error={type(e).__name__}: {e}",
                          actor=requested_by, assessment_id=self.assessment.id)
                    self.session.commit()
                    raise
            audit(self.session, "broker.request",
                  f"check={check_id} url={redact(decision.canonical_url)} status={status} bytes={len(body)}",
                  actor=requested_by, assessment_id=self.assessment.id)
            self.session.commit()
            if status in (301, 302, 303, 307, 308) and headers.get("location"):
                nxt = urljoin(decision.canonical_url, headers["location"])
                chain.append((decision.canonical_url, status, redact(nxt)))
                current = nxt  # re-validated at top of loop; scope escape => denied
                continue
            return BrokerResponse(decision.canonical_url, status, headers, body, chain)
        raise BrokerDenied(type("D", (), {"decision": "denied", "reasons": ["Too many redirects"]})())

    def _rate_limit(self):
        if self.scope.rate_limit_per_second and self.scope.rate_limit_per_second > 0:
            interval = 1.0 / self.scope.rate_limit_per_second
            wait = self._last_request_at + interval - time.monotonic()
            if wait > 0: time.sleep(min(wait, 5.0))
        self._last_request_at = time.monotonic()
