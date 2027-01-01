from __future__ import annotations
from pathlib import Path
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from .models import Base

def make_engine(database_url: str):
    engine = create_engine(database_url, future=True)
    if database_url.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def _fk(dbapi_conn, _rec):
            cur = dbapi_conn.cursor(); cur.execute("PRAGMA foreign_keys=ON"); cur.close()
    return engine

def make_session_factory(settings):
    settings.ensure_dirs()
    engine = make_engine(settings.database_url)
    return sessionmaker(bind=engine, expire_on_commit=False), engine

def init_db(settings):
    """Create schema directly (dev convenience); Alembic migration is the documented path."""
    factory, engine = make_session_factory(settings)
    Base.metadata.create_all(engine)
    return factory, engine

def run_migrations(settings):
    from alembic import command
    from alembic.config import Config
    settings.ensure_dirs()
    root = Path(__file__).resolve().parents[2]
    cfg = Config(str(root / "alembic.ini"))
    cfg.set_main_option("script_location", str(root / "migrations"))
    cfg.set_main_option("sqlalchemy.url", settings.database_url)
    command.upgrade(cfg, "head")
