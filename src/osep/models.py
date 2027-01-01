from __future__ import annotations
import enum, json
from datetime import datetime, timezone
from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

def utcnow(): return datetime.now(timezone.utc)

class Base(DeclarativeBase): pass

class FindingState(str, enum.Enum):
    CONFIRMED = "Confirmed"; PROBABLE = "Probable"; SUSPECTED = "Suspected"
    REJECTED = "Rejected"; UNVERIFIED = "Unverified"

class Severity(str, enum.Enum):
    CRITICAL = "critical"; HIGH = "high"; MEDIUM = "medium"; LOW = "low"; INFO = "info"; UNKNOWN = "unknown"

class Confidence(str, enum.Enum):
    HIGH = "high"; MEDIUM = "medium"; LOW = "low"; UNKNOWN = "unknown"

def norm_severity(v):
    s = str(v or "unknown").strip().lower()
    aliases = {"crit": "critical", "moderate": "medium", "informational": "info", "information": "info",
               "none": "info", "error": "high", "warning": "medium", "note": "low"}
    s = aliases.get(s, s)
    return s if s in {e.value for e in Severity} else "unknown"

def norm_confidence(v):
    s = str(v or "unknown").strip().lower()
    return s if s in {e.value for e in Confidence} else "unknown"

class Assessment(Base):
    __tablename__ = "assessments"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text, default="")
    authorisation: Mapped[str] = mapped_column(Text)  # explicit declaration, required
    status: Mapped[str] = mapped_column(String(40), default="draft")  # draft|running|completed
    execution_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    scopes = relationship("Scope", back_populates="assessment", cascade="all, delete-orphan")
    findings = relationship("Finding", back_populates="assessment", cascade="all, delete-orphan")

class Scope(Base):
    __tablename__ = "scopes"
    __table_args__ = (UniqueConstraint("assessment_id", "version"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    assessment_id: Mapped[int] = mapped_column(ForeignKey("assessments.id"))
    version: Mapped[int] = mapped_column(Integer, default=1)
    targets_json: Mapped[str] = mapped_column(Text, default="[]")  # list of base URLs
    excluded_paths_json: Mapped[str] = mapped_column(Text, default="[]")
    allow_private: Mapped[bool] = mapped_column(Boolean, default=False)
    max_requests: Mapped[int] = mapped_column(Integer, default=200)
    max_concurrency: Mapped[int] = mapped_column(Integer, default=2)
    timeout_seconds: Mapped[float] = mapped_column(Float, default=10.0)
    rate_limit_per_second: Mapped[float] = mapped_column(Float, default=5.0)
    max_response_bytes: Mapped[int] = mapped_column(Integer, default=1024 * 1024)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    assessment = relationship("Assessment", back_populates="scopes")
    @property
    def targets(self): return json.loads(self.targets_json or "[]")
    @property
    def excluded_paths(self): return json.loads(self.excluded_paths_json or "[]")

class Asset(Base):
    __tablename__ = "assets"
    __table_args__ = (UniqueConstraint("assessment_id", "url"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    assessment_id: Mapped[int] = mapped_column(ForeignKey("assessments.id"))
    url: Mapped[str] = mapped_column(String(2000))
    kind: Mapped[str] = mapped_column(String(40), default="web")  # web|api|unknown
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    notes: Mapped[str] = mapped_column(Text, default="")

class Provenance(Base):
    __tablename__ = "provenance"
    id: Mapped[int] = mapped_column(primary_key=True)
    assessment_id: Mapped[int] = mapped_column(ForeignKey("assessments.id"))
    source_type: Mapped[str] = mapped_column(String(60))  # import|engine|manual|verification|ai
    tool: Mapped[str] = mapped_column(String(200), default="")
    tool_version: Mapped[str] = mapped_column(String(100), default="")
    artefact_sha256: Mapped[str] = mapped_column(String(64), default="")
    actor: Mapped[str] = mapped_column(String(200), default="operator")
    detail: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

class Evidence(Base):
    __tablename__ = "evidence"
    id: Mapped[int] = mapped_column(primary_key=True)
    assessment_id: Mapped[int] = mapped_column(ForeignKey("assessments.id"))
    finding_id: Mapped[int | None] = mapped_column(ForeignKey("findings.id"), nullable=True)
    provenance_id: Mapped[int | None] = mapped_column(ForeignKey("provenance.id"), nullable=True)
    kind: Mapped[str] = mapped_column(String(60), default="text")  # artefact|http|text|manual
    title: Mapped[str] = mapped_column(String(500), default="")
    content: Mapped[str] = mapped_column(Text, default="")  # always redacted before storage
    artefact_sha256: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

class Observation(Base):
    __tablename__ = "observations"
    id: Mapped[int] = mapped_column(primary_key=True)
    assessment_id: Mapped[int] = mapped_column(ForeignKey("assessments.id"))
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id"), nullable=True)
    finding_id: Mapped[int | None] = mapped_column(ForeignKey("findings.id"), nullable=True)
    provenance_id: Mapped[int | None] = mapped_column(ForeignKey("provenance.id"), nullable=True)
    summary: Mapped[str] = mapped_column(Text)
    detail: Mapped[str] = mapped_column(Text, default="")
    conflict: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

class Hypothesis(Base):
    __tablename__ = "hypotheses"
    id: Mapped[int] = mapped_column(primary_key=True)
    assessment_id: Mapped[int] = mapped_column(ForeignKey("assessments.id"))
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id"), nullable=True)
    finding_id: Mapped[int | None] = mapped_column(ForeignKey("findings.id"), nullable=True)
    statement: Mapped[str] = mapped_column(Text)
    origin: Mapped[str] = mapped_column(String(40), default="deterministic")  # deterministic|ai|human
    status: Mapped[str] = mapped_column(String(40), default="open")  # open|supported|rejected|inconclusive
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

class Finding(Base):
    __tablename__ = "findings"
    id: Mapped[int] = mapped_column(primary_key=True)
    assessment_id: Mapped[int] = mapped_column(ForeignKey("assessments.id"))
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id"), nullable=True)
    title: Mapped[str] = mapped_column(String(500))
    description: Mapped[str] = mapped_column(Text, default="")
    remediation: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(20), default="unknown")
    confidence: Mapped[str] = mapped_column(String(20), default="unknown")
    state: Mapped[str] = mapped_column(String(30), default=FindingState.UNVERIFIED.value)
    rule_id: Mapped[str] = mapped_column(String(300), default="")
    cwe: Mapped[str] = mapped_column(String(40), default="")
    dedupe_key: Mapped[str] = mapped_column(String(64), default="", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    assessment = relationship("Assessment", back_populates="findings")

class Verification(Base):
    __tablename__ = "verifications"
    id: Mapped[int] = mapped_column(primary_key=True)
    assessment_id: Mapped[int] = mapped_column(ForeignKey("assessments.id"))
    finding_id: Mapped[int | None] = mapped_column(ForeignKey("findings.id"), nullable=True)
    hypothesis_id: Mapped[int | None] = mapped_column(ForeignKey("hypotheses.id"), nullable=True)
    evidence_id: Mapped[int | None] = mapped_column(ForeignKey("evidence.id"), nullable=True)
    outcome: Mapped[str] = mapped_column(String(30))  # confirmed|rejected|inconclusive
    method: Mapped[str] = mapped_column(String(200), default="")
    reason: Mapped[str] = mapped_column(Text, default="")
    actor: Mapped[str] = mapped_column(String(200), default="operator")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

class Approval(Base):
    __tablename__ = "approvals"
    id: Mapped[int] = mapped_column(primary_key=True)
    assessment_id: Mapped[int] = mapped_column(ForeignKey("assessments.id"))
    kind: Mapped[str] = mapped_column(String(60))  # operation|scope_amendment|human_confirmation
    subject: Mapped[str] = mapped_column(Text)  # JSON or description
    status: Mapped[str] = mapped_column(String(30), default="pending")  # pending|approved|denied
    requested_by: Mapped[str] = mapped_column(String(200), default="engine")
    decided_by: Mapped[str] = mapped_column(String(200), default="")
    reason: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

class Operation(Base):
    __tablename__ = "operations"
    id: Mapped[int] = mapped_column(primary_key=True)
    assessment_id: Mapped[int] = mapped_column(ForeignKey("assessments.id"))
    check_id: Mapped[str] = mapped_column(String(100))
    url: Mapped[str] = mapped_column(String(2000))
    method: Mapped[str] = mapped_column(String(10), default="GET")
    decision: Mapped[str] = mapped_column(String(30))  # allowed|approval_required|denied
    status: Mapped[str] = mapped_column(String(30), default="planned")  # planned|pending_approval|executed|blocked|failed
    approval_id: Mapped[int | None] = mapped_column(ForeignKey("approvals.id"), nullable=True)
    detail: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

class CoverageItem(Base):
    __tablename__ = "coverage_items"
    id: Mapped[int] = mapped_column(primary_key=True)
    assessment_id: Mapped[int] = mapped_column(ForeignKey("assessments.id"))
    area: Mapped[str] = mapped_column(String(500))
    status: Mapped[str] = mapped_column(String(30))  # tested|skipped|blocked|untested
    detail: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

class ImportRecord(Base):
    __tablename__ = "imports"
    id: Mapped[int] = mapped_column(primary_key=True)
    assessment_id: Mapped[int] = mapped_column(ForeignKey("assessments.id"))
    filename: Mapped[str] = mapped_column(String(300))
    format: Mapped[str] = mapped_column(String(40))
    artefact_sha256: Mapped[str] = mapped_column(String(64))
    record_count: Mapped[int] = mapped_column(Integer, default=0)
    tool: Mapped[str] = mapped_column(String(200), default="")
    tool_version: Mapped[str] = mapped_column(String(100), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

class AuditEvent(Base):
    __tablename__ = "audit_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    assessment_id: Mapped[int | None] = mapped_column(ForeignKey("assessments.id"), nullable=True)
    actor: Mapped[str] = mapped_column(String(200), default="operator")
    action: Mapped[str] = mapped_column(String(200))
    detail: Mapped[str] = mapped_column(Text, default="")  # redacted
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
