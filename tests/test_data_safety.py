"""V1.1 P0.3 — migration and data-safety proof.

Covers: V1-schema database upgrade with data intact, backup/restore
rehearsal into a fresh data dir, checksum-tamper refusal, overwrite
refusal, path-traversal entry refusal, and evidence integrity detection
of a corrupted artefact.
"""
import json
import zipfile
from pathlib import Path

import pytest
from sqlalchemy import select

from osep.backup import BackupError, create_backup, restore_backup, verify_integrity
from osep.cli import main as cli_main
from osep.config import Settings
from osep.db import init_db, run_migrations
from osep.evidence_store import EvidenceStore
from osep.models import Assessment, Evidence
from osep.services import create_assessment, manual_evidence


def _seed(settings):
    from osep.ingest import import_report
    factory, _ = init_db(settings)
    with factory() as s:
        a = create_assessment(s, "baseline", "I own this app",
                              ["http://127.0.0.1:9/"], allow_private=True)
        manual_evidence(s, a.id, "note", "evidence body for backup rehearsal")
        # Import creates a preserved artefact in the evidence store.
        payload = json.dumps([{"title": "Imported claim", "severity": "low",
                               "url": "http://127.0.0.1:9/"}]).encode()
        import_report(s, settings, a.id, "generic.json", payload)
        return a.id


def test_v1_schema_upgrade_preserves_data(settings):
    # Build the DB through the real Alembic path (migration 0001 = V1 schema),
    # seed data, then run migrations again (upgrade to head) and confirm the
    # data survives. This is the harness every future additive migration
    # must pass with a fixture at the previous revision.
    run_migrations(settings)
    aid = _seed(settings)
    run_migrations(settings)  # upgrade head, idempotent at head
    factory, _ = init_db(settings)
    with factory() as s:
        a = s.get(Assessment, aid)
        assert a is not None and a.name == "baseline"
        ev = s.scalars(select(Evidence)).all()
        assert ev and any(e.artefact_sha256 for e in ev)


def test_backup_restore_rehearsal(settings, tmp_path):
    aid = _seed(settings)
    dest = tmp_path / "backup.zip"
    result = create_backup(settings, dest)
    assert dest.exists() and result["entries"] >= 2 and len(result["sha256"]) == 64

    restored_settings = Settings(data_dir=tmp_path / "restored")
    out = restore_backup(restored_settings, dest)
    assert out["evidence_files"] >= 1
    factory, _ = init_db(restored_settings)
    with factory() as s:
        a = s.get(Assessment, aid)
        assert a is not None and a.name == "baseline"
    report = verify_integrity(restored_settings)
    assert report["ok"], report


def test_restore_refuses_overwrite_without_force(settings, tmp_path):
    _seed(settings)
    dest = tmp_path / "backup.zip"
    create_backup(settings, dest)
    with pytest.raises(BackupError, match="not empty"):
        restore_backup(settings, dest)
    out = restore_backup(settings, dest, force=True)
    assert out["restored_entries"] >= 2


def test_restore_refuses_tampered_backup(settings, tmp_path):
    _seed(settings)
    dest = tmp_path / "backup.zip"
    create_backup(settings, dest)
    # Rewrite the archive with a modified DB entry but the original manifest.
    tampered = tmp_path / "tampered.zip"
    with zipfile.ZipFile(dest) as zin, zipfile.ZipFile(tampered, "w") as zout:
        for name in zin.namelist():
            data = zin.read(name)
            if name == "osep.db":
                mid = len(data) // 2
                data = data[:mid] + bytes([data[mid] ^ 0xFF]) + data[mid + 1:]
            zout.writestr(name, data)
    fresh = Settings(data_dir=tmp_path / "fresh")
    with pytest.raises(BackupError, match="Checksum mismatch"):
        restore_backup(fresh, tampered)
    assert not fresh.db_path.exists()  # nothing written on failure


def test_restore_refuses_traversal_entry(settings, tmp_path):
    evil = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil, "w") as z:
        z.writestr("osep.db", b"not a db")
        z.writestr("../escape.txt", b"pwned")
        z.writestr("manifest.json", json.dumps(
            {"format_version": 1, "entries": {"osep.db": "0" * 64,
                                              "../escape.txt": "0" * 64}}))
    fresh = Settings(data_dir=tmp_path / "fresh2")
    with pytest.raises(BackupError, match="Unsafe"):
        restore_backup(fresh, evil)
    assert not (tmp_path / "escape.txt").exists()


def test_integrity_detects_corrupt_and_missing_artefacts(settings):
    _seed(settings)
    assert verify_integrity(settings)["ok"]
    store = EvidenceStore(settings.evidence_dir)
    digest = store.put(b"important evidence")
    path = settings.evidence_dir / digest[:2] / digest
    path.write_bytes(b"tampered content")
    report = verify_integrity(settings)
    assert not report["ok"]
    assert any(digest in p for p in report["problems"])
    # Missing referenced artefact is also a failure.
    path.write_bytes(b"important evidence")
    factory, _ = init_db(settings)
    with factory() as s:
        ref = next(e.artefact_sha256 for e in s.scalars(select(Evidence)).all()
                   if e.artefact_sha256)
    (settings.evidence_dir / ref[:2] / ref).unlink()
    report = verify_integrity(settings)
    assert not report["ok"] and ref in report["missing"]


def test_cli_backup_restore_verify(settings, tmp_path, capsys):
    _seed(settings)
    dest = tmp_path / "cli-backup.zip"
    assert cli_main(["--data-dir", str(settings.data_dir), "backup", str(dest)]) == 0
    assert cli_main(["--data-dir", str(settings.data_dir), "verify-integrity"]) == 0
    fresh_dir = tmp_path / "cli-restored"
    assert cli_main(["--data-dir", str(fresh_dir), "restore", str(dest)]) == 0
    assert cli_main(["--data-dir", str(fresh_dir), "verify-integrity"]) == 0
    out = capsys.readouterr().out
    assert '"ok": true' in out
