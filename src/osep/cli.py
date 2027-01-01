from __future__ import annotations
import argparse, json, sys
from pathlib import Path
from sqlalchemy import select
from . import assess as engine
from .config import Settings
from .db import init_db, run_migrations
from .ingest import import_report
from .models import Approval, Assessment, Finding
from .reports import build_report, findings_csv, report_html, report_json
from .services import ServiceError, create_assessment, decide_approval, manual_evidence

def main(argv=None):
    p = argparse.ArgumentParser(prog="osep", description="Open Security Evidence Platform (working name)")
    p.add_argument("--data-dir", help="Data directory (default: OSEP_DATA_DIR or ~/.local/share/osep)")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("init-db", help="Run Alembic migrations (creates database)")
    sub.add_parser("migrate", help="Alias for init-db")
    c = sub.add_parser("create-assessment")
    c.add_argument("--name", required=True); c.add_argument("--authorisation", required=True)
    c.add_argument("--target", action="append", required=True, help="Authorised base URL (repeatable)")
    c.add_argument("--description", default=""); c.add_argument("--allow-private", action="store_true")
    c.add_argument("--exclude-path", action="append", default=[])
    c.add_argument("--max-requests", type=int, default=200)
    sub.add_parser("list-assessments")
    i = sub.add_parser("import"); i.add_argument("assessment_id", type=int); i.add_argument("file")
    i.add_argument("--format", default=None)
    m = sub.add_parser("manual-evidence"); m.add_argument("assessment_id", type=int)
    m.add_argument("--title", required=True); m.add_argument("--content", required=True)
    m.add_argument("--asset-url", default=""); m.add_argument("--severity", default="unknown")
    f = sub.add_parser("list-findings"); f.add_argument("assessment_id", type=int, nargs="?")
    pl = sub.add_parser("plan"); pl.add_argument("assessment_id", type=int)
    r = sub.add_parser("run-assessment"); r.add_argument("assessment_id", type=int)
    r.add_argument("--use-ai", action="store_true")
    ap = sub.add_parser("list-approvals")
    d = sub.add_parser("decide-approval"); d.add_argument("approval_id", type=int)
    d.add_argument("--approve", action="store_true"); d.add_argument("--deny", action="store_true")
    ex = sub.add_parser("execute-operation"); ex.add_argument("operation_id", type=int)
    rt = sub.add_parser("retest"); rt.add_argument("finding_id", type=int)
    e = sub.add_parser("export-report"); e.add_argument("assessment_id", type=int)
    e.add_argument("--format", choices=("json", "html", "csv"), default="json")
    e.add_argument("--out", default=None)
    sv = sub.add_parser("serve"); sv.add_argument("--host", default=None); sv.add_argument("--port", type=int, default=None)
    bk = sub.add_parser("backup", help="Write a verified backup ZIP (DB + evidence + manifest)")
    bk.add_argument("file")
    rs = sub.add_parser("restore", help="Restore a backup ZIP after checksum verification")
    rs.add_argument("file"); rs.add_argument("--force", action="store_true",
                                             help="Overwrite a non-empty data directory")
    sub.add_parser("verify-integrity", help="Verify evidence store hashes against DB references")
    args = p.parse_args(argv)
    settings = Settings.from_env()
    if args.data_dir: settings.data_dir = Path(args.data_dir).expanduser()
    try:
        if args.command in ("init-db", "migrate"):
            run_migrations(settings)
            print(f"Database migrated: {settings.db_path}")
            return 0
        if args.command in ("backup", "restore", "verify-integrity"):
            from .backup import BackupError, create_backup, restore_backup, verify_integrity
            try:
                if args.command == "backup":
                    print(json.dumps(create_backup(settings, Path(args.file)), indent=2))
                    return 0
                if args.command == "restore":
                    print(json.dumps(restore_backup(settings, Path(args.file),
                                                    force=args.force), indent=2))
                    return 0
                report = verify_integrity(settings)
                print(json.dumps(report, indent=2))
                return 0 if report["ok"] else 1
            except BackupError as e:
                print(f"Error: {e}", file=sys.stderr); return 2
        factory, _engine = init_db(settings)
        with factory() as s:
            if args.command == "create-assessment":
                a = create_assessment(s, args.name, args.authorisation, args.target,
                                      description=args.description, allow_private=args.allow_private,
                                      excluded_paths=args.exclude_path, max_requests=args.max_requests)
                print(json.dumps({"assessment_id": a.id, "name": a.name}))
            elif args.command == "list-assessments":
                for a in s.scalars(select(Assessment).order_by(Assessment.id)).all():
                    print(f"{a.id}\t{a.status}\t{a.name}")
            elif args.command == "import":
                if Path(args.file).stat().st_size > settings.max_import_bytes:
                    raise ServiceError(f"File too large (limit {settings.max_import_bytes} bytes)")
                data = Path(args.file).read_bytes()
                result = import_report(s, settings, args.assessment_id, Path(args.file).name,
                                       data, fmt=args.format)
                print(json.dumps(result, indent=2))
            elif args.command == "manual-evidence":
                fnd = manual_evidence(s, args.assessment_id, args.title, args.content,
                                      asset_url=args.asset_url, severity=args.severity)
                print(json.dumps({"finding_id": fnd.id, "state": fnd.state}))
            elif args.command == "list-findings":
                q = select(Finding).order_by(Finding.id)
                if args.assessment_id: q = q.where(Finding.assessment_id == args.assessment_id)
                for fnd in s.scalars(q).all():
                    print(f"{fnd.id}\t{fnd.state}\t{fnd.severity}/{fnd.confidence}\t{fnd.title}")
            elif args.command == "plan":
                ops = engine.create_plan(s, args.assessment_id)
                print(json.dumps({"operations": len(ops),
                                  "pending_approval": sum(1 for o in ops if o.status == "pending_approval")}))
            elif args.command == "run-assessment":
                summary = engine.run_assessment(s, settings, args.assessment_id, use_ai=args.use_ai)
                print(json.dumps(summary, indent=2, default=str))
            elif args.command == "list-approvals":
                for apv in s.scalars(select(Approval).order_by(Approval.id)).all():
                    print(f"{apv.id}\t{apv.status}\t{apv.kind}\t{apv.subject[:120]}")
            elif args.command == "decide-approval":
                if args.approve == args.deny: raise ServiceError("Pass exactly one of --approve or --deny")
                apv = decide_approval(s, args.approval_id, args.approve)
                print(json.dumps({"approval_id": apv.id, "status": apv.status}))
            elif args.command == "execute-operation":
                print(json.dumps(engine.execute_approved_operation(s, settings, args.operation_id), indent=2))
            elif args.command == "retest":
                print(json.dumps(engine.retest_finding(s, settings, args.finding_id), indent=2))
            elif args.command == "export-report":
                report = build_report(s, args.assessment_id, settings.product_name)
                text = {"json": report_json, "html": report_html, "csv": findings_csv}[args.format](report)
                if args.out: Path(args.out).write_text(text); print(f"Wrote {args.out}")
                else: print(text)
            elif args.command == "serve":
                import uvicorn
                from .web import create_app
                host = args.host or settings.host; port = args.port or settings.port
                import os as _os
                if host not in ("127.0.0.1", "localhost", "::1") and \
                        _os.environ.get("OSEP_ALLOW_NON_LOOPBACK") != "1":
                    print("Refusing non-loopback bind: the UI has no authentication. "
                          "Set OSEP_ALLOW_NON_LOOPBACK=1 only behind your own authenticated proxy.",
                          file=sys.stderr)
                    return 2
                print(f"Serving {settings.product_name} on http://{host}:{port} (loopback by default)")
                uvicorn.run(create_app(settings, factory), host=host, port=port)
        return 0
    except ServiceError as e:
        print(f"Error: {e}", file=sys.stderr); return 2
    except FileNotFoundError as e:
        print(f"Error: file not found: {e.filename}", file=sys.stderr); return 2

if __name__ == "__main__":
    raise SystemExit(main())
