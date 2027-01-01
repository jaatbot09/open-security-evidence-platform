"""Backup, restore, and evidence-integrity verification (V1.1 P0.3).

A backup is a ZIP containing:
  - osep.db            (consistent SQLite snapshot via the backup API)
  - evidence/<xx>/<sha256>  (content-addressed artefacts, copied as-is)
  - manifest.json      (format version + SHA-256 of every other entry)

Restore verifies every entry against the manifest before writing anything,
refuses path traversal in entry names, and refuses to overwrite a non-empty
data directory unless explicitly forced. The CSRF secret is deliberately
NOT backed up; a restored instance generates a fresh one.
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import tempfile
import zipfile
from pathlib import Path

from sqlalchemy import select

from .db import make_session_factory
from .models import Evidence, ImportRecord
from .security import sha256_hex

FORMAT_VERSION = 1
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")


class BackupError(Exception):
    pass


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def create_backup(settings, dest: Path) -> dict:
    settings.ensure_dirs()
    if not settings.db_path.exists():
        raise BackupError(f"No database at {settings.db_path}; run init-db first")
    dest = Path(dest)
    if dest.exists():
        raise BackupError(f"Refusing to overwrite existing file: {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)

    entries: dict[str, str] = {}
    with tempfile.TemporaryDirectory() as td:
        snapshot = Path(td) / "osep.db"
        src = sqlite3.connect(f"file:{settings.db_path}?mode=ro", uri=True)
        try:
            dst = sqlite3.connect(snapshot)
            try:
                src.backup(dst)
            finally:
                dst.close()
        finally:
            src.close()
        with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as z:
            z.write(snapshot, "osep.db")
            entries["osep.db"] = _sha256_file(snapshot)
            if settings.evidence_dir.exists():
                for path in sorted(settings.evidence_dir.rglob("*")):
                    if not path.is_file() or path.name.endswith(".tmp"):
                        continue
                    rel = path.relative_to(settings.evidence_dir).as_posix()
                    arc = f"evidence/{rel}"
                    z.write(path, arc)
                    entries[arc] = _sha256_file(path)
            manifest = {"format_version": FORMAT_VERSION, "entries": entries}
            z.writestr("manifest.json", json.dumps(manifest, indent=2, sort_keys=True))
    return {"backup": str(dest), "entries": len(entries),
            "sha256": _sha256_file(dest), "size": dest.stat().st_size}


def _safe_entry(name: str) -> bool:
    if name == "osep.db" or name == "manifest.json":
        return True
    parts = name.split("/")
    return (len(parts) == 3 and parts[0] == "evidence"
            and re.fullmatch(r"[0-9a-f]{2}", parts[1]) is not None
            and _HASH_RE.fullmatch(parts[2]) is not None
            and parts[2][:2] == parts[1])


def restore_backup(settings, src: Path, force: bool = False) -> dict:
    src = Path(src)
    if not src.exists():
        raise BackupError(f"Backup not found: {src}")
    settings.ensure_dirs()
    existing = [p for p in (settings.db_path,) if p.exists()]
    existing += [p for p in settings.evidence_dir.rglob("*") if p.is_file()] \
        if settings.evidence_dir.exists() else []
    if existing and not force:
        raise BackupError(
            "Data directory is not empty; refusing to overwrite without --force")

    with zipfile.ZipFile(src) as z:
        names = z.namelist()
        for name in names:
            if not _safe_entry(name):
                raise BackupError(f"Unsafe or unexpected entry in backup: {name!r}")
        if "manifest.json" not in names or "osep.db" not in names:
            raise BackupError("Backup is missing manifest.json or osep.db")
        try:
            manifest = json.loads(z.read("manifest.json"))
        except (ValueError, KeyError) as exc:
            raise BackupError(f"Unreadable manifest: {exc}") from exc
        if manifest.get("format_version") != FORMAT_VERSION:
            raise BackupError(f"Unsupported backup format: {manifest.get('format_version')!r}")
        entries = manifest.get("entries") or {}
        if set(entries) != set(names) - {"manifest.json"}:
            raise BackupError("Manifest does not match archive contents")
        # Verify everything before writing anything.
        payloads = {}
        for name, expected in entries.items():
            data = z.read(name)
            if sha256_hex(data) != expected:
                raise BackupError(f"Checksum mismatch for {name}; restore aborted")
            payloads[name] = data

    # Validate the database snapshot is a readable SQLite file before install.
    with tempfile.TemporaryDirectory() as td:
        probe = Path(td) / "probe.db"
        probe.write_bytes(payloads["osep.db"])
        try:
            conn = sqlite3.connect(f"file:{probe}?mode=ro", uri=True)
            try:
                row = conn.execute("PRAGMA integrity_check").fetchone()
            finally:
                conn.close()
        except sqlite3.Error as exc:
            raise BackupError(f"Backup database is not readable SQLite: {exc}") from exc
        if not row or row[0] != "ok":
            raise BackupError(f"Backup database integrity_check failed: {row}")

    settings.db_path.write_bytes(payloads["osep.db"])
    restored = 0
    for name, data in payloads.items():
        if name.startswith("evidence/"):
            target = settings.evidence_dir / name[len("evidence/"):]
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            restored += 1
    return {"restored_entries": len(payloads), "evidence_files": restored,
            "data_dir": str(settings.data_dir)}


def verify_integrity(settings) -> dict:
    """Walk the evidence store and cross-check DB artefact references.

    Returns a report dict; ``ok`` is False if any stored file's content does
    not hash to its name, or any DB-referenced artefact is missing/corrupt.
    Unreferenced artefacts are reported, not treated as failure (they can
    legitimately exist after a restore or manual copy).
    """
    settings.ensure_dirs()
    problems: list[str] = []
    stored: dict[str, Path] = {}
    if settings.evidence_dir.exists():
        for path in sorted(settings.evidence_dir.rglob("*")):
            if not path.is_file() or path.name.endswith(".tmp"):
                continue
            digest = path.name
            if not _HASH_RE.fullmatch(digest) or path.parent.name != digest[:2]:
                problems.append(f"unexpected file in evidence store: {path}")
                continue
            if _sha256_file(path) != digest:
                problems.append(f"corrupt artefact (content hash != name): {digest}")
            stored[digest] = path

    referenced: set[str] = set()
    if settings.db_path.exists():
        factory, _engine = make_session_factory(settings)
        with factory() as s:
            for model in (Evidence, ImportRecord):
                for digest in s.scalars(select(model.artefact_sha256)).all():
                    if digest:
                        referenced.add(digest)
    missing = sorted(referenced - set(stored))
    for digest in missing:
        problems.append(f"referenced artefact missing from store: {digest}")
    unreferenced = sorted(set(stored) - referenced)
    return {"ok": not problems, "stored_artefacts": len(stored),
            "referenced_artefacts": len(referenced),
            "missing": missing, "unreferenced": unreferenced,
            "problems": problems}
