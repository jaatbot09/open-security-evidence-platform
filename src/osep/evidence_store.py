from __future__ import annotations
import re
from pathlib import Path
from .security import sha256_hex

class EvidenceStore:
    """Content-addressed artefact store. Keys are SHA-256 hashes only,
    so caller-supplied names can never traverse the filesystem."""
    def __init__(self, root: Path):
        self.root = Path(root); self.root.mkdir(parents=True, exist_ok=True)
    def put(self, data: bytes) -> str:
        digest = sha256_hex(data)
        path = self._path(digest)
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            import secrets as _s
            tmp = path.with_name(path.name + f".{_s.token_hex(6)}.tmp")
            tmp.write_bytes(data)
            try: tmp.replace(path)
            except FileExistsError: tmp.unlink(missing_ok=True)
        return digest
    def get(self, digest: str) -> bytes:
        return self._path(digest).read_bytes()
    def exists(self, digest: str) -> bool:
        try: return self._path(digest).exists()
        except ValueError: return False
    def verify(self, digest: str) -> bool:
        return self.exists(digest) and sha256_hex(self.get(digest)) == digest
    def _path(self, digest: str) -> Path:
        if not re.fullmatch(r"[0-9a-f]{64}", digest or ""):
            raise ValueError("Invalid artefact hash")
        return self.root / digest[:2] / digest
