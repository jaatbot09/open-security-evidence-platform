from __future__ import annotations
import ipaddress, socket
from urllib.parse import urlparse, urlunparse

class ScopeError(ValueError): pass

def canonical_url(raw: str) -> str:
    if not raw or len(raw) > 2000: raise ScopeError("URL empty or too long")
    p = urlparse(raw.strip())
    if p.scheme not in ("http", "https"): raise ScopeError(f"Scheme not allowed: {p.scheme!r}")
    if p.username or p.password: raise ScopeError("URLs with embedded credentials are not allowed")
    if not p.hostname: raise ScopeError("URL has no host")
    if "\\" in raw or ";" in p.path:
        raise ScopeError("Backslash/semicolon path parameters are not allowed")
    lowered = p.path.lower()
    if any(enc in lowered for enc in ("%2e", "%2f", "%5c", "%252e", "%252f")):
        raise ScopeError("Encoded dot/separator path segments are not allowed")
    host = p.hostname.lower().rstrip(".")
    try: port = p.port
    except ValueError: raise ScopeError("Invalid port")
    netloc = host
    if ":" in host and not host.startswith("["): netloc = f"[{host}]"
    if port: netloc += f":{port}"
    path = p.path or "/"
    # Reject dot-segment tricks in the raw path; normalise conservatively.
    parts = []
    for seg in path.split("/"):
        if seg == "..":
            if parts: parts.pop()
        elif seg not in ("", "."):
            parts.append(seg)
    norm_path = "/" + "/".join(parts)
    if path.endswith("/") and not norm_path.endswith("/"): norm_path += "/"
    return urlunparse((p.scheme, netloc, norm_path, "", p.query, ""))

def effective_port(url: str) -> int:
    p = urlparse(url)
    return p.port or (443 if p.scheme == "https" else 80)

def host_of(url: str) -> str:
    return (urlparse(url).hostname or "").lower()

def is_private_host(host: str, resolver=None) -> tuple[bool, list[str]]:
    """Return (is_private_or_loopback_or_reserved, resolved_ips).
    Unresolvable hosts are treated as private (fail closed) by callers
    that require resolution."""
    host = host.lower().strip("[]")
    if host in ("localhost",) or host.endswith(".localhost") or host.endswith(".local"):
        return True, ["127.0.0.1"]
    try:
        ip = ipaddress.ip_address(host)
        return (not ip.is_global), [str(ip)]  # includes CGNAT/shared, private, loopback, reserved
    except ValueError:
        pass
    resolver = resolver or _default_resolver
    try:
        ips = resolver(host)
    except Exception:
        return True, []  # fail closed: cannot prove it is public
    if not ips: return True, []
    for raw in ips:
        try: ip = ipaddress.ip_address(raw)
        except ValueError: return True, list(ips)
        if not ip.is_global:
            return True, list(ips)
    return False, list(ips)

def _default_resolver(host: str):
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    return sorted({info[4][0] for info in infos})

def url_in_scope(url: str, targets: list[str], excluded_paths: list[str]) -> tuple[bool, str]:
    try: canon = canonical_url(url)
    except ScopeError as e: return False, str(e)
    p = urlparse(canon)
    for raw_target in targets:
        t = urlparse(canonical_url(raw_target))
        if p.scheme != t.scheme: continue
        if (p.hostname or "") != (t.hostname or ""): continue
        if effective_port(canon) != effective_port(raw_target): continue
        base = t.path or "/"
        if base != "/" and not (p.path == base.rstrip("/") or p.path.startswith(base.rstrip("/") + "/")):
            continue
        excluded = False
        for ex in excluded_paths or []:
            ex = ex if ex.startswith("/") else "/" + ex
            if p.path == ex or p.path.startswith(ex.rstrip("/") + "/"):
                excluded = True; break
        if excluded: return False, f"Path {p.path} is excluded by scope"
        return True, "in scope"
    return False, "URL does not match any authorised scope target (scheme/host/port/path)"
