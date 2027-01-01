from __future__ import annotations
import os
from dataclasses import dataclass, field
from pathlib import Path

@dataclass
class Settings:
    product_name: str = "Open Security Evidence Platform"
    data_dir: Path = field(default_factory=lambda: Path.home() / ".local" / "share" / "osep")
    host: str = "127.0.0.1"
    port: int = 8765
    max_import_bytes: int = 10 * 1024 * 1024
    max_import_records: int = 10000
    max_nesting_depth: int = 40
    ai_provider: str = "disabled"  # disabled | ollama | cloud
    ai_base_url: str = "http://127.0.0.1:11434"
    ai_model: str = ""
    ai_api_key_env: str = "OSEP_AI_API_KEY"
    ai_timeout_seconds: float = 30.0
    allowed_hosts: tuple = ("127.0.0.1", "localhost")

    @property
    def db_path(self): return self.data_dir / "osep.db"
    @property
    def evidence_dir(self): return self.data_dir / "evidence"
    @property
    def database_url(self): return f"sqlite:///{self.db_path}"

    @classmethod
    def from_env(cls, overrides=None):
        s = cls()
        env = os.environ
        if env.get("OSEP_PRODUCT_NAME"): s.product_name = env["OSEP_PRODUCT_NAME"]
        if env.get("OSEP_DATA_DIR"): s.data_dir = Path(env["OSEP_DATA_DIR"]).expanduser()
        if env.get("OSEP_HOST"): s.host = env["OSEP_HOST"]
        if env.get("OSEP_PORT"): s.port = int(env["OSEP_PORT"])
        if env.get("OSEP_AI_PROVIDER"): s.ai_provider = env["OSEP_AI_PROVIDER"].strip().lower()
        if env.get("OSEP_AI_BASE_URL"): s.ai_base_url = env["OSEP_AI_BASE_URL"]
        if env.get("OSEP_AI_MODEL"): s.ai_model = env["OSEP_AI_MODEL"]
        if env.get("OSEP_ALLOWED_HOSTS"):
            s.allowed_hosts = tuple(h.strip().lower() for h in env["OSEP_ALLOWED_HOSTS"].split(",") if h.strip())
        if s.ai_provider not in ("disabled", "ollama", "cloud"):
            raise ValueError(f"Unknown OSEP_AI_PROVIDER: {s.ai_provider!r} (expected disabled, ollama, or cloud)")
        if not (1 <= s.port <= 65535): raise ValueError("OSEP_PORT out of range")
        if overrides:
            for k, v in overrides.items(): setattr(s, k, v)
        return s

    def ensure_dirs(self):
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        try:
            self.data_dir.chmod(0o700); self.evidence_dir.chmod(0o700)
        except OSError:
            pass
    def csrf_secret(self) -> bytes:
        self.ensure_dirs()
        path = self.data_dir / ".csrf_secret"
        if not path.exists():
            import secrets as _secrets
            path.write_bytes(_secrets.token_bytes(32))
            try: path.chmod(0o600)
            except OSError: pass
        return path.read_bytes()
