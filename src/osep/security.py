from __future__ import annotations
import hashlib, hmac, re, secrets

_SECRET_PATTERNS = [
    (re.compile(r"(?i)([\"']?(?:api[_-]?key|access[_-]?token|auth[_-]?token|password|passwd|secret|client[_-]?secret|sessionid|session_id)[\"']?\s*[:=]\s*[\"']?)([^\s,;\"']+)"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\bAuthorization:\s*\S+\s+[^\r\n]+"), "Authorization: [REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b"), "[REDACTED-JWT]"),
    (re.compile(r"(?i)(https?://)[^/@\s]+@"), r"\1[REDACTED]@"),
    (re.compile(r"(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?token|password|passwd|secret|client[_-]?secret)\b\s*[:=]\s*([^\s,;\"']+)"), r"\1=[REDACTED]"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-+/=]{8,}"), "Bearer [REDACTED]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED-AWS-KEY]"),
    (re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"), "[REDACTED-GITHUB-TOKEN]"),
    (re.compile(r"\bsk-[A-Za-z0-9\-_]{16,}\b"), "[REDACTED-API-KEY]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), "[REDACTED-PRIVATE-KEY]"),
    (re.compile(r"(?i)([?&](?:token|key|password|secret|api_key|sig|signature|x-amz-signature|sessionid)=)[^&\s]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\b(Set-Cookie|Cookie):\s*[^\r\n]+"), r"\1: [REDACTED]"),
]

def redact(text):
    if text is None: return None
    out = str(text)
    for pat, repl in _SECRET_PATTERNS:
        out = pat.sub(repl, out)
    return out

def redact_obj(obj):
    if isinstance(obj, str): return redact(obj)
    if isinstance(obj, dict):
        sensitive = ("key", "token", "password", "secret", "session", "authorization", "cookie")
        return {k: ("[REDACTED]" if any(s in str(k).lower() for s in sensitive) else redact_obj(v))
                for k, v in obj.items()}
    if isinstance(obj, (list, tuple)): return [redact_obj(v) for v in obj]
    return obj

def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def new_csrf_token() -> str:
    return secrets.token_urlsafe(32)

def csrf_ok(expected, supplied) -> bool:
    return bool(expected and supplied) and hmac.compare_digest(str(expected), str(supplied))

def csv_safe_cell(value) -> str:
    s = "" if value is None else str(value)
    if s.lstrip(" \t\r")[:1] in ("=", "+", "-", "@"):
        return "'" + s
    return s

def safe_filename(name: str) -> str:
    base = re.split(r"[/\\]", str(name or "upload"))[-1]
    base = re.sub(r"[^A-Za-z0-9._-]", "_", base).strip(".") or "upload"
    return base[:120]


def sign_csrf_token(secret: bytes) -> str:
    raw = secrets.token_urlsafe(24)
    sig = hmac.new(secret, raw.encode(), hashlib.sha256).hexdigest()
    return f"{raw}.{sig}"

def csrf_token_valid(secret: bytes, token) -> bool:
    if not token or "." not in str(token): return False
    raw, sig = str(token).rsplit(".", 1)
    expected = hmac.new(secret, raw.encode(), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig)
